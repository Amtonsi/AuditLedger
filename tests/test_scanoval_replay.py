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


def same_pairs(count):
    rows = dict.fromkeys(range(count), "true")
    return {key: {kind: replay.summarize(rows, rows) for kind in ("definitions", "tests")}
            for key in ("reference_python", "reference_rust", "python_rust")}


class ArchiveReplayTests(TestCase):
    def test_strict_registry_counts_must_fit_available_reference_objects(self):
        proof = {"definitions": 1, "tests": 1, "exact": {"definitions": True, "tests": True},
                 "comparisons": same_pairs(1), "coverage": {"available": 1, "incomplete": 0, "missing": 0,
                     "diagnostics": {"confirmed_absent": 0, "not_applicable": 0, "error": 0, "not_collected": 0,
                                     "partial": 0, "mentions_absence": 0, "mentions_error": 0, "gaps": {}}},
                 "registry_comparison": {"literal_objects": 1, "excluded_registry_objects": 0, "exact": 1,
                                         "unresolved": 0, "representation_differences": 0, "counts": {"typed_value": 1}}}
        flags = {"snapshot": False, "inventory": True, "history": False}
        self.assertTrue(replay.strict_match(proof, **flags))
        proof["registry_comparison"]["counts"] = {"absent": 1}
        with self.assertRaises(ValueError):
            replay.strict_match(proof, **flags)
        proof["coverage"]["diagnostics"]["confirmed_absent"] = 1
        self.assertTrue(replay.strict_match(proof, **flags))
        proof["registry_comparison"]["excluded_registry_objects"] = 1
        with self.assertRaises(ValueError):
            replay.strict_match(proof, **flags)

    def test_strict_match_rejects_contradictory_status_counts_across_pairs(self):
        unknown = replay.summarize({1: "unknown"}, {1: "unknown"})
        self.assertEqual((unknown["matched"], unknown["matched_boolean"]), (1, 0))
        proof = {"definitions": 1, "tests": 1, "exact": {"definitions": True, "tests": True},
                 "comparisons": same_pairs(1)}
        flags = {"inventory": False, "snapshot": False, "history": False}
        for key in proof["comparisons"]:
            with self.subTest(key=key):
                proof["comparisons"] = same_pairs(1)
                proof["comparisons"][key]["definitions"] = unknown
                with self.assertRaises(ValueError):
                    replay.strict_match(proof, **flags)
        for pair in proof["comparisons"].values():
            pair["definitions"] = unknown
        self.assertTrue(replay.strict_match(proof, **flags))
        flags["snapshot"] = True
        for rows, counts in ((replay.summarize({1: "true"}, {1: "true"}), {"true": 1}),
                             (unknown, {"true": 1})):
            with self.subTest(counts=counts, boolean=rows["matched_boolean"]):
                proof["independent_snapshot"] = {"equal_outcomes": True, "definitions": rows, "counts": counts}
                with self.assertRaises(ValueError):
                    replay.strict_match(proof, **flags)
        proof["independent_snapshot"]["counts"] = {"unknown": 1}
        self.assertTrue(replay.strict_match(proof, **flags))

    def run_replay(self, archived=ARCHIVE_XML, facts=FACTS_XML, rules=RULES_XML, *, round_trip=True,
                   snapshot=None, inventory=None):
        with TemporaryDirectory() as folder:
            paths = [Path(folder) / name for name in ("rules.xml", "facts.xml", "archive.xml")]
            for path, text in zip(paths, (rules, facts, archived), strict=True):
                path.write_bytes(text.encode())
            native = {"tests": {("oval:demo:tst:7", "2", "1"): "true"},
                      "definitions": {("oval:demo:def:1", "1", "1"): "true"}}
            native["coverage"] = {"available": 1, "incomplete": 0, "missing": 0,
                                  "diagnostics": {"error": 0, "not_collected": 0, "confirmed_absent": 0,
                                                  "not_applicable": 0, "partial": 0, "gaps": {},
                                                  "mentions_absence": 0, "mentions_error": 0}}
            if round_trip is not None:
                native["definitions_round_trip"] = round_trip
            with mock.patch.object(replay, "native_outcomes", return_value=native):
                return replay.replay(*paths, snapshot or Path("unit-test"), snapshot=snapshot, inventory=inventory)

    def test_criterion_conflict_stays_visible_even_when_definitions_match(self):
        result = self.run_replay()
        self.assertEqual(result["exact"], {"definitions": True, "tests": False})
        self.assertIs(result["generator_timestamp_equal"], False)
        self.assertEqual(result["test_differences"]["totals"], {"all_on_existing_files": 1})
        self.assertEqual(result["test_differences"]["examples"][0]["evidence"]["absent_reported_false"], 1)
        self.assertNotIn("do-not-export", json.dumps(result))
        self.assertNotIn("file.dll", json.dumps(result))

    def test_windows_report_requires_explicit_native_confirmation(self):
        for marker in (None, False, 1, "true"):
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, "Rust.*round.trip"):
                self.run_replay(round_trip=marker)
        result = self.run_replay()
        self.assertEqual(result["report_round_trip"], {"python": True, "rust": True})
        self.assertEqual(result["collection_errors"], {"objects": 0, "linked": 0, "mentions_both": 0, "other": 0})

    def test_native_confirmation_is_read_from_the_test_response(self):
        with TemporaryDirectory() as folder:
            exe = Path(folder) / "fixture.exe"
            exe.touch()

            def native(command, *, cwd, **kwargs):
                response = {"definitions": [], "tests": [], "coverage": {"diagnostics": {}},
                            "rules_sha256": replay.sha(b"rules"), "facts_sha256": replay.sha(b"facts")}
                if marker is not None:
                    response["definitions_round_trip"] = marker
                (cwd / "native.json").write_text(json.dumps(response), encoding="utf8")

            with mock.patch.object(replay.subprocess, "run", side_effect=native):
                for marker in (None, False, 1, "true", True):
                    with self.subTest(marker=marker):
                        result = replay.native_outcomes(exe, b"facts", b"rules")
                        self.assertIs(result["definitions_round_trip"], marker is True)

    def test_rejects_a_report_that_loses_a_definition_during_serialization(self):
        with mock.patch.object(replay, "report_outcomes", return_value={}):
            with self.assertRaisesRegex(ValueError, "serialization"):
                self.run_replay()
        with mock.patch.object(replay.oval_evaluator, "coverage", return_value={"available": 0}):
            with self.assertRaisesRegex(ValueError, "collection coverage"):
                self.run_replay()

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

    def test_rejects_misplaced_or_unexpected_archive_outcomes(self):
        self.assertEqual(len(replay.reference(BytesIO(ARCHIVE_XML.encode()))["definitions"]), 1)
        shadow = '<definition definition_id="oval:demo:def:1" version="1" result="false"/>'
        for xml in (ARCHIVE_XML.replace('</test>', shadow + '</test>'),
                    ARCHIVE_XML.replace('</test>', '<test test_id="oval:demo:tst:7" version="2" result="true"/></test>'),
                    ARCHIVE_XML.replace('</tests>', '<extra/></tests>'),
                    ARCHIVE_XML.replace('</results>', '</results><results/>'),
                    ARCHIVE_XML.replace('</system>', '<other>' + shadow + '</other></system>')):
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                replay.reference(BytesIO(xml.encode()))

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

    def test_later_coverage_is_optional_and_the_inventory_is_only_opened_after_replay(self):
        from auditledger import managed_inventory

        facts = FACTS_XML.replace("</system_info>", "<architecture>x64</architecture>"
                                  "<os_version>10.0.1</os_version></system_info>")
        archive = ARCHIVE_XML.replace(FACTS_XML.replace("10:01:00", "10:00:00"), facts)
        system = {"platform": "windows", "host": "do-not-export.example", "architecture": "x64", "release": "10.0.1"}
        later = {"format": "auditledger-windows-offline/1", "platform": "windows",
                 "captured_at": "2026-01-02T00:00:00Z", "inventory": {**system, "registry_facts": {
                     r"HKEY_LOCAL_MACHINE\PrivateKey!PrivateName": [{"windows_view": "64_bit", "status": "absent"}]}}}
        with TemporaryDirectory() as folder:
            snapshot = Path(folder) / "snapshot.json"
            snapshot.write_text(json.dumps({"report": system}), encoding="utf-8")
            inventory = Path(folder) / "later.json"

            def native(command, *, cwd, **kwargs):
                self.assertFalse(inventory.exists())
                self.assertEqual(sorted(p.name for p in cwd.iterdir()), ["definitions.xml", "inventory.json"])
                original = (cwd / "inventory.json").read_bytes()
                self.assertEqual(json.loads(original), system)
                data = {"inventory_sha256": replay.sha(original), "rules_sha256": replay.sha(RULES_XML.encode()),
                        "definitions": [["oval:demo:def:1", "1", "1", "unknown"]], "coverage": {}, "registry_views": []}
                if with_trace:
                    data["trace"] = {"oval:demo:tst:7": ["unknown", "comparison"]}
                (cwd / "native.json").write_text(json.dumps(data), encoding="utf-8")
                if provide_inventory:
                    inventory.write_text(json.dumps(later), encoding="utf-8")

            with mock.patch.object(replay.subprocess, "run", side_effect=native), \
                    mock.patch.object(managed_inventory, "windows_report", side_effect=json.loads):
                for with_trace in (False, True):
                    with self.subTest(trace=with_trace):
                        provide_inventory = False
                        original = self.run_replay(archive, facts, snapshot=snapshot)
                        self.assertNotIn("later_registry_coverage", original)
                        provide_inventory = True
                        both = self.run_replay(archive, facts, snapshot=snapshot, inventory=inventory)
                        result = both.pop("later_registry_coverage")
                        self.assertEqual(result["false"], dict.fromkeys(("all", "some", "none", "untraced"), 0))
                        self.assertEqual(result["true"], {"all": 0, "some": 0, "none": int(with_trace),
                                                          "untraced": int(not with_trace)})
                        inventory_only = self.run_replay(archive, facts, inventory=inventory)
                        self.assertNotIn("later_registry_coverage", inventory_only)
                        self.assertEqual(both.pop("registry_comparison"), inventory_only["registry_comparison"])
                        self.assertEqual(both, original)
                        inventory.unlink()

    def test_independent_export_must_match_the_reference_host_build_and_architecture(self):
        facts = replay.oval_evaluator.characteristics_document(FACTS_XML.replace(
            "</system_info>", "<architecture>x64</architecture><os_version>10.0.1</os_version></system_info>"
        ).encode())
        valid = {"host": "DO-NOT-EXPORT.EXAMPLE", "platform": "windows",
                 "architecture": "64-разрядная", "release": "10.0.1"}
        with TemporaryDirectory() as folder, mock.patch.object(replay.subprocess, "run") as native:
            sample = Path(folder) / "snapshot.json"
            for change in ({"host": "other"}, {"architecture": "x86"}, {"release": "10.0.2"},
                           {"host": ""}, {"architecture": None}, {"release": ["10.0.1"]}):
                sample.write_text(json.dumps({"report": {**valid, **change}}), encoding="utf8")
                with self.subTest(field=next(iter(change))), self.assertRaisesRegex(ValueError, "hostname"):
                    replay.snapshot_outcomes(Path("not-run.exe"), sample, b"", {}, reference_facts=facts)
            native.assert_not_called()
            sample.write_text(json.dumps({"report": valid}), encoding="utf8")
            engine = Path(folder) / "offline.exe"
            engine.touch()

            def return_empty(command, *, cwd, **kwargs):
                inventory = (cwd / "inventory.json").read_bytes()
                self.assertEqual(json.loads(inventory), valid)
                result = {"inventory_sha256": replay.sha(inventory), "rules_sha256": replay.sha(b""),
                          "definitions": [], "coverage": {}, "registry_views": []}
                (cwd / "native.json").write_text(json.dumps(result), encoding="utf8")

            native.side_effect = return_empty
            result = replay.snapshot_outcomes(engine, sample, b"", {}, reference_facts=facts)
            self.assertTrue(result["host_version_architecture_match"])
            self.assertIsNone(result["summary_system"])
            self.assertFalse(result["same_state_proven"])
            self.assertNotIn("do-not-export", json.dumps(result).lower())
            native.assert_called_once()

    def test_summary_labels_require_known_consistent_workstation_builds(self):
        baseline = {"role": "workstation", "product_type": 1, "architecture": "x64"}
        for release, name, expected in [
            ("6.1.7600", "Microsoft Windows 7", "windows7"),
            ("6.1.7601", "Microsoft Windows 7 Professional", "windows7"),
            ("10.0.17763", "Windows 10 Enterprise", "windows10"),
            ("10.0.19045", "Windows 10 Pro", "windows10"),
            ("10.0.22000", "Windows 11", None),
            ("10.0.26100", "Windows 10", None),
            ("10.0.26100", "Windows Server 2025", None),
            ("10.0.99999", "Windows 10", None),
            ("6.1.7601", "Windows Server 2008 R2", None),
            ("5.1.2600", "Windows XP", None),
        ]:
            data = {**baseline, "release": release, "build": release.split(".")[2], "os": name}
            with self.subTest(release=release, caption=name):
                self.assertEqual(replay.summary_system(data), expected)
        valid = {**baseline, "release": "10.0.17763", "build": "17763", "os": "Windows 10"}
        for changes in ({"role": "server"}, {"role": "domain_controller"}, {"role": None},
                        {"product_type": True}, {"product_type": 3}, {"installation_type": "Server Core"},
                        {"build": "19045"}, {"audit": None}, {"os": []}):
            with self.subTest(changes=changes):
                self.assertIsNone(replay.summary_system({**valid, **changes}))

    def test_refuses_malformed_ambiguous_and_non_windows_inventory(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "sample.json"
            for content in ('{}', '{"report":[]}', '{"report":{"platform":"linux"}}',
                            '{"report":{"platform":"linux","platform":"windows"}}'):
                path.write_text(content, encoding="utf-8")
                with self.subTest(), self.assertRaises(ValueError):
                    replay.saved_inventory(path)

    def test_cli_rejects_missing_proof_before_saving_a_strict_report(self):
        from contextlib import redirect_stderr
        from io import StringIO

        exact = {"definitions": True, "tests": True}
        baseline = {"definitions": 1, "tests": 1, "exact": exact, "comparisons": same_pairs(1)}
        match = {"equal_outcomes": True, "definitions": replay.summarize({1: "true"}, {1: "true"})}
        bad_pair = same_pairs(1)
        bad_pair["reference_rust"]["definitions"] = replay.summarize({1: "true"}, {1: "false"})
        for extra, partial in (
            ([], {"comparisons": {}}),
            ([], {"comparisons": bad_pair}),
            (["--snapshot", "saved"], {"independent_snapshot": {
                "equal_outcomes": True, "definitions": replay.summarize({1: "true"}, {})}}),
            (["--inventory", "inventory"], {"registry_comparison": {
                "literal_objects": 1, "exact": 1, "counts": {"presence_difference": 1}}}),
            ([], {"exact": {}}),
            ([], {"exact": {"definitions": True}}),
            ([], {"exact": {**exact, "tests": 1}}),
            ([], {"exact": {**exact, "other": True}}),
            (["--inventory", "inventory"], {}),
            (["--inventory", "inventory"], {"registry_comparison": {}}),
            (["--snapshot", "saved"], {}),
            (["--snapshot", "saved"], {"independent_snapshot": {}}),
            (["--snapshot", "saved"], {"independent_snapshot": {**match, "equal_outcomes": "false"}}),
            (["--snapshot", "saved", "--history-archive", "zip"], {"independent_snapshot": match}),
        ):
            with self.subTest(extra=extra, partial=partial), TemporaryDirectory() as folder:
                output = Path(folder) / "summary.json"
                cmd = ["replay", "--facts", "facts", "--definitions", "rules", "--results", "export",
                       "--native-test", "test", *extra, "--output", str(output)]
                with mock.patch.object(replay, "replay", return_value={**baseline, **partial}), \
                        mock.patch("sys.argv", cmd), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                    replay.main()
                self.assertEqual(error.exception.code, 2)
                self.assertFalse(output.exists())

    def test_strict_evidence_distinguishes_an_extra_row_from_malformed_data(self):
        proof = {"definitions": 1, "tests": 1, "exact": {"definitions": True, "tests": True},
                 "comparisons": same_pairs(1)}
        flags = {"inventory": False, "snapshot": False, "history": False}
        self.assertTrue(replay.strict_match(proof, **flags))
        proof["comparisons"]["reference_rust"]["tests"] = replay.summarize(
            {1: "true"}, {1: "true", 2: "false"})
        proof["comparisons"]["python_rust"]["tests"] = proof["comparisons"]["reference_rust"]["tests"]
        proof["exact"]["tests"] = False
        self.assertFalse(replay.strict_match(proof, **flags))

    def test_same_facts_success_cannot_hide_independent_difference(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "summary.json"
            command = ["replay", "--facts", "facts", "--definitions", "rules", "--results", "export",
                       "--native-test", "test", "--snapshot", "agent", "--output", str(output)]
            proof = {"definitions": 1, "tests": 1,
                     "exact": {"definitions": True, "tests": True},
                     "comparisons": same_pairs(1),
                     "independent_snapshot": {"equal_outcomes": False,
                                              "definitions": replay.summarize({1: "true"}, {1: "false"})}}
            with mock.patch.object(replay, "replay", return_value=proof), mock.patch("sys.argv", command):
                self.assertEqual(replay.main(), 1)
                self.assertEqual(json.loads(output.read_bytes()), proof)
                with self.assertRaises(SystemExit):
                    replay.main()

    def test_collection_diagnostics_count_each_object_once(self):
        from xml.etree.ElementTree import Element, SubElement
        rules = Element(replay.D + "oval_definitions")
        objects = SubElement(rules, replay.D + "objects")
        facts = Element(replay.S + "oval_system_characteristics")
        collected = SubElement(facts, replay.S + "collected_objects")
        for i, (kind, flags) in enumerate([
            ("registry", ("does not exist",)), ("registry", ("not collected", "error")),
            ("file", ("not collected",)), ("file", ("complete", "incomplete")), ("service", ()),
            ("file", ("not applicable",)), ("file", ("complete",)),
        ], start=1):
            identifier = f"oval:demo:obj:{i}"
            SubElement(objects, replay.oval_altex.WIN_DEF + kind + "_object", id=identifier, version="1")
            for instance, flag in enumerate(flags, start=1):
                row = SubElement(collected, replay.S + "object", id=identifier,
                                 variable_instance=str(instance), version="1", flag=flag)
                if flag == "error":
                    SubElement(row, replay.S + "message").text = "\n".join(
                        f'Variable Processor: Object with object_ref="oval:demo:obj:{ref}" has invalid status: "{state}".'
                        for ref, state in [(1, "does not exist"), (1, "does not exist"), (1, "error"),
                                           (2, "error"), (100, "error"), (4, "error")])
        result = replay.oval_evaluator.coverage(rules, facts)
        self.assertEqual([result[k] for k in ("available", "incomplete", "missing")], [3, 3, 1])
        self.assertEqual(result["diagnostics"], {
            "confirmed_absent": 1, "not_applicable": 1, "error": 1, "not_collected": 1, "partial": 1,
            "gaps": {"registry": 1, "file": 2, "service": 1}, "mentions_absence": 1, "mentions_error": 0,
        })

    def test_collection_error_groups_are_deduplicated_across_messages_and_instances(self):
        from xml.etree.ElementTree import Element, SubElement

        rules = Element(replay.D + "oval_definitions")
        objects = SubElement(rules, replay.D + "objects")
        facts = Element(replay.S + "oval_system_characteristics")
        collected = SubElement(facts, replay.S + "collected_objects")
        for i in range(1, 6):
            SubElement(objects, replay.oval_altex.WIN_DEF + "file_object", id=f"oval:demo:obj:{i}", version="1")

        def add(i, flag, refs=(), *, instance="1", version="1"):
            row = SubElement(collected, replay.S + "object", id=f"oval:demo:obj:{i}", version=version,
                             variable_instance=instance, flag=flag)
            for target, status in refs:
                SubElement(row, replay.S + "message").text = (
                    f'Variable Processor: Object with object_ref="oval:demo:obj:{target}" '
                    f'has invalid status: "{status}".'
                )

        absent, failed = (1, "does not exist"), (2, "error")
        add(1, "does not exist")
        add(2, "error", [failed])  # A self-reference cannot explain this object.
        add(3, "error", [absent, absent])
        add(3, "error", [failed, failed], instance="2")
        add(4, "error", [absent])
        add(5, "error", [failed])
        add(5, "error", [absent], version="2")  # Only version 1 was requested.
        add(6, "error", [failed])  # A collected object outside this catalogue.
        diagnostics = replay.oval_evaluator.coverage(rules, facts)["diagnostics"]
        self.assertEqual((diagnostics["mentions_absence"], diagnostics["mentions_error"]), (2, 2))
        self.assertEqual(replay.collection_errors(rules, facts, diagnostics),
                         {"objects": 4, "linked": 3, "mentions_both": 1, "other": 1})
        with self.assertRaisesRegex(ValueError, "collection error"):
            replay.collection_errors(rules, facts, {**diagnostics, "error": 5})

    def test_collection_summary_export_omits_original_messages(self):
        from datetime import datetime, timezone
        from auditledger import oval_export

        saved = {"id": "fixture", "source_name": "offline", "asset": "192.0.2.1", "platform": "windows",
                 "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc), "input_sha256": "e" * 64,
                 "report": {"counts": {}, "total": 0, "results": [], "evaluation": {"coverage": {
                     "available": 4, "incomplete": 3, "missing": 2, "examples": [{"id": "DO_NOT_EXPORT"}],
                     "diagnostics": {"confirmed_absent": 4, "not_applicable": 0, "error": 2, "not_collected": 1,
                                     "partial": 0, "mentions_absence": 1, "mentions_error": 1},
                 }}}}
        xml = oval_export.render_xml(oval_export.report_context(saved)).decode()
        for line in ("Подтверждено отсутствие 4", "ошибки сбора 2", "На отсутствующий объект 1",
                     "на другой объект с ошибкой 1", "2 без записи в снимке"):
            self.assertIn(line, xml)
        self.assertNotIn("DO_NOT_EXPORT", xml)

    def test_export_separates_context_rows_from_findings_and_preserves_instance(self):
        from datetime import datetime, timezone
        from xml.etree import ElementTree
        from auditledger import oval_export

        saved = {"id": "fixture", "source_name": "offline", "asset": "192.0.2.1", "platform": "windows",
                 "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc), "input_sha256": "e" * 64,
                 "report": {"counts": {"non_vulnerability": 1}, "total": 1, "results": [
                     {"id": "oval:test:def:1", "version": "1", "instance": "560", "class": "inventory",
                      "result": "true", "title": "Installed product", "tests": [], "references": []}]}}
        context = oval_export.report_context(saved)
        self.assertEqual(context["results"], [])
        self.assertEqual(context["supporting_results"][0]["instance"], "560")
        xml = ElementTree.fromstring(oval_export.render_xml(context))
        self.assertEqual(xml.findall("results/result"), [])
        item = xml.find("supporting_results/result")
        self.assertEqual((item.get("class"), item.get("status"), item.get("instance")), ("inventory", "true", "560"))

    def test_matches_include_every_status_but_only_true_and_false_are_boolean(self):
        statuses = ("false", "true", "unknown", "not evaluated", "error", "not applicable")
        expected = {("oval:demo:def:1", "2", str(i)): status for i, status in enumerate(statuses, 1)}
        expected[("oval:demo:def:1", "3", "1")] = "unknown"
        actual = dict(reversed(list(expected.items())))
        expected[("oval:demo:def:2", "1", "1")] = "unknown"
        actual[("oval:demo:def:2", "1", "1")] = "true"
        expected[("oval:demo:def:3", "1", "1")] = "true"
        actual[("oval:demo:def:3", "2", "1")] = "true"
        summary = replay.summarize(expected, actual)
        self.assertEqual(summary["matched"], 7)
        self.assertEqual(summary["matched_boolean"], 2)
        self.assertEqual(summary["matched_by_result"], {**dict.fromkeys(statuses, 1), "unknown": 2})
        self.assertEqual(list(summary["matched_by_result"]), sorted(statuses))
        self.assertEqual(summary["changes"], [{"from": "unknown", "to": "true", "count": 1}])
        self.assertEqual(summary["different"], 1)
        self.assertEqual((summary["missing"], summary["extra"]), (1, 1))
        self.assertNotIn("oval:demo", json.dumps(summary))

    def test_cli_distinguishes_matching_statuses_and_matching_boolean_results(self):
        from contextlib import redirect_stdout
        from io import StringIO

        reference = {"private-id-1": "unknown", "private-id-2": "true"}
        same = replay.summarize(reference, reference)
        other = replay.summarize(reference, {**reference, "private-id-2": "false"})
        report = {"definitions": 2, "tests": 2, "exact": {"definitions": True, "tests": True},
                  "comparisons": {pair: {"definitions": same, "tests": same} for pair in same_pairs(2)},
                  "independent_snapshot": {"equal_outcomes": False, "definitions": other}}
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()) as stream:
            command = ["replay", "--facts", "facts", "--definitions", "rules", "--results", "export",
                       "--native-test", "test", "--snapshot", "agent", "--output", str(Path(folder) / "summary")]
            with mock.patch.object(replay, "replay", return_value=report), mock.patch("sys.argv", command):
                self.assertEqual(replay.main(), 1)
        self.assertNotIn("private-id", stream.getvalue())
        primary, independent = [json.loads(line) for line in stream.getvalue().splitlines()]
        for kind in ("definitions", "tests"):
            summary = primary["reference_rust"][kind]
            self.assertEqual((summary["matched"], summary["matched_boolean"]), (2, 1))
            self.assertEqual(summary["matched_by_result"]["unknown"], 1)
        self.assertEqual(independent["snapshot_definitions"]["matched"], 1)
        self.assertEqual(independent["snapshot_definitions"]["matched_boolean"], 0)

    def test_counts_an_unmatched_instance_in_both_directions(self):
        one = {("oval:demo:tst:7", "2", "1"): "true"}
        two = {("oval:demo:tst:7", "2", "2"): "true"}
        self.assertEqual(replay.summarize(one, two),
                         {"matched": 0, "matched_boolean": 0, "matched_by_result": dict.fromkeys(replay.oval.RESULT_LABELS, 0),
                          "different": 0, "missing": 1, "extra": 1, "changes": []})
