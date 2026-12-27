from hashlib import sha256
from importlib import import_module
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

comparison = import_module("scripts.acceptance.compare-scanoval")


def results(*rows, systems=1):
    content = "".join(
        f'<definition definition_id="oval:demo:def:{identifier}" version="1" result="{result}"/>'
        for identifier, result in rows
    )
    system = f"<system><definitions>{content}</definitions></system>"
    return (f'<oval_results xmlns="{comparison.oval.NS["r"]}"><results>'
            f'{system * systems}</results></oval_results>').encode()


class CompareDefinitionsTests(TestCase):
    def run_comparison(self, reference, engine, report_status="false"):
        report = {"results": [{"id": "oval:demo:def:1", "instance": "1", "version": "1",
                               "result": report_status, "tests": [], "references": []}],
                  "host": "fixture", "evaluation": {"facts_sha256": "1" * 64}}
        with TemporaryDirectory() as folder, mock.patch.object(
            comparison.oval_evaluator, "evaluate", return_value=(engine, report)
        ):
            file = Path(folder) / "results.xml"
            file.write_bytes(reference)
            return comparison.compare(file, file, file)

    def test_checks_every_definition_including_non_vulnerability_rows(self):
        a = results((1, "false"), (2, "unknown"))
        b = results((1, "false"), (2, "false"))
        result = self.run_comparison(a, b)
        self.assertFalse(result["status_parity"])
        self.assertEqual(result["status_matches"], 1)
        self.assertEqual(result["status_disagreements"],
                         [{"reference": "unknown", "auditledger": "false", "count": 1}])

    def test_positive_parity_detects_true_outside_the_filtered_report(self):
        ref = results((1, "false"), (2, "true"))
        engine = results((1, "false"), (2, "unknown"))
        for left, right in ((ref, engine), (engine, ref)):
            with self.subTest(reference=left):
                result = self.run_comparison(left, right)
                self.assertFalse(result["positive_parity"])
                self.assertEqual(result["all_positive_disagreements"], 1)

    def test_extra_engine_row_fails_even_when_filtered_from_report(self):
        report = self.run_comparison(results((1, "false")), results((1, "false"), (2, "false")))
        self.assertFalse(report["status_parity"])
        self.assertEqual(report["engine_definitions_missing_from_reference"], 1)

    def test_full_positive_counts_include_unpaired_rows_and_non_reported_classes(self):
        ref = results((1, "false"), (2, "true"), (3, "true"), (4, "false"), (5, "true"), (6, "error"))
        actual = results((1, "false"), (2, "false"), (3, "true"), (4, "true"), (7, "true"), (8, "unknown"))
        result = self.run_comparison(ref, actual)
        self.assertEqual(result["all_positive_disagreements"], 4)
        self.assertFalse(result["positive_parity"])
        self.assertEqual(result["status_matches"], 2)
        self.assertEqual(result["status_matches_boolean"], 2)
        self.assertEqual(result["all_definition_results"], {
            "rows": 8, "paired": 4, "different": 2, "unpaired": 4, "opposite_boolean": 2,
            "reference_true": 3, "auditledger_true": 3, "true_overlap": 1,
            "reference_only_true": 2, "auditledger_only_true": 2,
            "missing_from_engine_by_result": {"true": 1, "error": 1},
            "missing_from_reference_by_result": {"true": 1, "unknown": 1},
        })
        # The historical filtered counters still describe the one displayed row.
        self.assertEqual(result["scanoval_true"], 0)
        self.assertEqual(result["auditledger_true"], 0)

    def test_distinct_versions_and_instances_are_never_paired_by_identifier(self):
        base = results((1, "false"), (2, "true"))
        for replacement in (b'version="2"', b'version="1" variable_instance="2"'):
            with self.subTest(replacement=replacement):
                other = base.replace(b'version="1" result="true"', replacement + b' result="true"')
                report = self.run_comparison(base, other)
                self.assertFalse(report["status_parity"])
                self.assertEqual(report["all_positive_disagreements"], 2)
                self.assertEqual(report["all_definition_results"]["rows"], 3)
                self.assertEqual(report["all_definition_results"]["unpaired"], 2)
                self.assertEqual(report["status_disagreements"], [])

    def test_reference_fingerprint_describes_compared_bytes_even_if_path_is_replaced(self):
        raw = results((1, "false")) + b"\n"
        with TemporaryDirectory() as folder:
            file = Path(folder) / "results.xml"
            file.write_bytes(raw)

            def replace_after_read(*args, **kwargs):
                file.write_bytes(results((1, "true")))
                return raw, {"results": [], "host": "fixture", "evaluation": {"facts_sha256": "1" * 64}}

            with mock.patch.object(comparison.oval_evaluator, "evaluate", side_effect=replace_after_read):
                report = comparison.compare(file, file, file)
            self.assertEqual(report["reference_sha256"], sha256(raw).hexdigest())

    def test_matching_non_boolean_states_do_not_become_negative_results(self):
        raw = results((1, "false"), (2, "unknown"), (3, "not evaluated"))
        result = self.run_comparison(raw, raw)
        self.assertTrue(result["status_parity"])
        self.assertEqual(result["status_matches"], 3)
        self.assertEqual(result["status_matches_boolean"], 1)
        self.assertEqual(result["scanoval_true"], 0)

    def test_rejects_split_duplicate_or_malformed_definition_collections(self):
        raw = results((1, "false"))
        for xml in (raw.replace(b"</definitions>", b"</definitions><definitions/>"),
                    raw.replace(b"</system>", b'<definitions xmlns=""><definition/></definitions></system>'),
                    raw.replace(b"</results>", b'<system xmlns=""/></results>'),
                    raw.replace(b"</definitions>", b'<definition xmlns=""/></definitions>'),
                    raw.replace(b"</definitions>", b"<unexpected/></definitions>"),
                    raw.replace(b"</results>", b"</results><results/>")):
            with self.subTest(xml=xml):
                with self.assertRaises(ValueError):
                    comparison.indexed_results(BytesIO(xml))

    def test_rejects_results_hidden_outside_their_collection(self):
        raw = results((1, "true"))
        shadow = b'<definition definition_id="oval:demo:def:1" version="1" result="false"/>'
        for xml in (raw.replace(b'/>', b'>' + shadow + b'</definition>', 1),
                    raw.replace(b'</system>', shadow + b'</system>'),
                    raw.replace(b'</system>', b'<other>' + shadow + b'</other></system>'),
                    raw.replace(b'</system>', b'<other><definitions/></other></system>')):
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                comparison.indexed_results(BytesIO(xml))

    def test_foreign_rule_definition_is_not_an_outcome_and_deep_markup_is_rejected(self):
        raw = results((1, "true"))
        embedded = (f'<oval_definitions xmlns="{comparison.oval.NS["d"]}"><definitions>'
                    '<definition id="oval:demo:def:1" version="1"/></definitions></oval_definitions>').encode()
        decorated = raw.replace(b'<results>', embedded + b'<results>')
        self.assertEqual(comparison.indexed_results(BytesIO(decorated)),
                         {("oval:demo:def:1", "1", "1"): "true"})
        nested = b'<extra>' * 64 + b'</extra>' * 64
        with self.assertRaises(ValueError):
            comparison.indexed_results(BytesIO(raw.replace(b'</system>', nested + b'</system>')))

    def test_invalid_filtered_row_cannot_agree_with_an_absent_result(self):
        raw = results((2, "false"))
        with self.assertRaises(ValueError):
            self.run_comparison(raw, raw, report_status=None)

    def test_rejects_empty_duplicate_and_malformed_results(self):
        for raw in (results(), results((1, "false"), (1, "true")), results((1, "no")),
                    results((1, "true"), systems=2), results((1, "true")).replace(b' version="1"', b'')):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    comparison.indexed_results(BytesIO(raw))

    def test_derived_view_must_match_engine(self):
        raw = results((1, "true"))
        self.assertFalse(self.run_comparison(raw, raw)["status_parity"])
