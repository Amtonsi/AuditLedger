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

    def test_matching_non_boolean_states_do_not_become_negative_results(self):
        raw = results((1, "false"), (2, "unknown"), (3, "not evaluated"))
        result = self.run_comparison(raw, raw)
        self.assertTrue(result["status_parity"])
        self.assertEqual(result["status_matches"], 3)
        self.assertEqual(result["scanoval_true"], 0)

    def test_rejects_empty_duplicate_and_malformed_results(self):
        for raw in (results(), results((1, "false"), (1, "true")), results((1, "no")),
                    results((1, "true"), systems=2), results((1, "true")).replace(b' version="1"', b'')):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    comparison.indexed_results(BytesIO(raw))

    def test_derived_view_must_match_engine(self):
        raw = results((1, "true"))
        self.assertFalse(self.run_comparison(raw, raw)["status_parity"])
