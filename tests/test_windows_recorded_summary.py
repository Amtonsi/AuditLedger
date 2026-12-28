"""Compare stored Windows answers separately from vulnerability findings."""
from copy import deepcopy
import itertools
import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import unittest

from auditledger import task_compare
from auditledger.answer_quality import AnswerQuality, STATES


def row(profile, number, answer, *, instance="1", source="1", version="1", kind=None):
    item = {"id": f"oval:fixture:def:{number}", "version": version,
            "source_profile": profile, "source_instance": source, "instance": instance,
            "result": answer, "title": "private title", "tests": [{"id": "private detail"}]}
    if kind:
        item["class"] = kind
    return item


def sample(*items, host="device.example", asset="192.0.2.100"):
    return {
        "id": "fixture", "platform": "windows", "asset": asset,
        "report": {"host": host, "windows_oval": {
            "evaluation": {"mode": "windows-recorded", "parts": [
                {"profile": "alpha", "rules_sha256": "a" * 64},
                {"profile": "beta", "rules_sha256": "b" * 64},
            ]},
            "results": list(items), "policy_results": [],
        }},
    }


def compare(before, after, same_scope=True):
    return task_compare.windows_oval_summary("192.0.2.100", before, after, same_scope=same_scope)


class RecordedWindowsTests(unittest.TestCase):
    def test_receipt_time_in_a_legacy_capture_field_is_not_an_observation(self):
        saved = sample(row("alpha", 1, "true", kind="inventory"))["report"]
        a = dict(saved, facts_captured_at="2026-12-01T09:00:00Z")
        b = dict(saved, facts_captured_at="2026-12-02T09:00:00Z")
        for marker in ("received", "unknown", "other", "", None, {"private": 1}, ["agent"]):
            for first, second in ((dict(a, facts_time_source=marker), b),
                                  (a, dict(b, facts_time_source=marker))):
                with self.subTest(marker=marker):
                    q = self.inventory_delta(first, second)["windows_oval_quality"]
                    self.assertEqual([d["code"] for d in q["timing"]], ["undated"])
                    self.assertEqual((q["matched"], q["changed"]), (1, 0))
                    self.assertNotIn("private", json.dumps(q))
        q = self.inventory_delta(dict(a, facts_time_source="reported"),
                                 dict(b, facts_time_source="agent"))["windows_oval_quality"]
        self.assertEqual([d["code"] for d in q["timing"]], ["forward"])

    def test_damaged_reference_preserves_the_other_saved_references(self):
        item = {"id": "example-record", "product": "example", "bdu_ids": ["example-reference", {"private": 1}],
                "version": {"private": 2}, "applicability": {"status": "confirmed"}}
        delta = self.inventory_delta({"audit": {"vulnerability_matches": [item]}}, {})
        self.assertEqual(delta["windows_audit_incomplete"], {"before": 1, "after": 0})
        self.assertEqual(delta["findings"][0]["references"], ["example-record", "example-reference"])
        self.assertNotIn("private", json.dumps(delta))

    def test_damaged_adjacent_metadata_cannot_hide_intact_oval_rows(self):
        answer = sample(row("alpha", 1, "true", kind="inventory"))["report"]
        for audit in [
            None, "private", {"catalogs": []}, {"catalogs": {"test": True}},
            {"applicability_review": [42]}, {"bdu_only": None},
            {"vulnerability_matches": {"name": "private"}},
            {"vulnerability_matches": [None, {"id": ["private"]}]},
            {"bdu_only": [{"id": "test", "bdu_ids": {"name": "private"}, "scope": []}]},
            {"vulnerability_matches": [{"id": "test", "applicability": ["private"]}]},
            {"catalogs": {"test": {"content_sha256": ["private"]}}},
        ]:
            with self.subTest(audit=audit):
                delta = self.inventory_delta(dict(answer, audit=audit), answer)
                self.assertEqual(delta["windows_oval_quality"]["matched"], 1)
                self.assertEqual(delta["windows_audit_incomplete"], {"before": 1, "after": 0})
                self.assertNotIn("windows_oval_incomplete", delta)
                self.assertNotIn("private", json.dumps(delta))
        self.assertNotIn("windows_audit_incomplete", self.inventory_delta(answer, dict(answer, audit={})))

    def test_corrupt_oval_section_is_reported_even_without_profile_rows(self):
        for broken in ("private", False, 0, [], [{"name": "private"}]):
            with self.subTest(broken=broken):
                delta = self.inventory_delta({"windows_oval": broken}, {})
                self.assertEqual(delta["windows_oval_comparison"], [])
                self.assertNotIn("windows_oval_quality", delta)
                self.assertEqual(delta["windows_oval_incomplete"], [
                    {"asset": "192.0.2.100", "side": "before", "declared": None, "observed": 0,
                     "invalid_rows": True, "invalid_section": True}])
                self.assertNotIn("private", json.dumps(delta))

    def test_capture_order_is_per_source_pair_not_per_run_or_profile(self):
        def saved(answer, stamp):
            value = sample(row("alpha", 1, answer), row("beta", 2, "unknown"))
            value["report"]["facts_captured_at"] = stamp
            value["captured_at"] = "2026-12-28T21:00:00Z"
            return value

        first = saved("true", "2026-12-01T02:00:00.000000001Z")
        first["id"] = "8919cb7f-38f0-4446-87dc-4ffd78762a0b"
        quality = AnswerQuality()
        for code, date in [
            ("forward", "20261201T050000,0000000020+0300"),
            ("same_time", "2026-12-01T03:00:00.000000001+01:00"),
            ("reversed", "2026-12-01T02:00:00Z"),
            ("undated", "2026-12-01T02:00:00.0000000011Z"),
            ("undated", "2026-12-01T02:00:00"),
            ("undated", None), ("undated", {"name": "private"}),
            ("same_source", "2026-12-03T02:00:00Z"),
        ]:
            later = saved("false", date)
            if code == "same_source":
                later["origin_snapshot_id"] = first["id"].upper()
            task_compare.windows_oval_summary("sample", first, later, same_scope=True, quality=quality)
        task_compare.windows_oval_summary("sample", first, None, same_scope=True, quality=quality)
        q = quality.summary()
        self.assertEqual({item["code"]: (item["matched"], item["changed"]) for item in q["timing"]},
                         {"forward": (2, 1), "reversed": (2, 1), "same_time": (2, 1),
                          "undated": (8, 4), "same_source": (2, 1)})
        self.assertEqual((q["matched"], q["changed"]), (16, 8))
        self.assertEqual(q["excluded"][0]["before"], 2)
        for key in ("matched", "changed"):
            self.assertEqual(sum(item[key] for item in q["timing"]), q[key])
        for private in (first["id"], "private", "device.example", "2026-12"):
            self.assertNotIn(private, json.dumps(q))

    def test_timing_does_not_substitute_a_receipt_date_for_missing_facts(self):
        a = sample(row("alpha", 1, "unknown", kind="inventory"))["report"]
        b = dict(a, facts_captured_at="2026-12-01T12:00:00Z")
        q = self.inventory_delta(a, b)["windows_oval_quality"]
        self.assertEqual([(item["code"], item["matched"], item["changed"]) for item in q["timing"]],
                         [("undated", 1, 0)])
        q = self.inventory_delta(a, {})["windows_oval_quality"]
        self.assertFalse(q.get("timing"))

    def test_broken_parent_name_excludes_only_its_pairs_even_with_a_stored_hostname(self):
        baseline = sample(row("alpha", 1, "true"))
        for value in (17, True, False, [], ["private"], {}, {"name": "private"}, "  ", "..."):
            with self.subTest(value=value):
                later = sample(row("alpha", 1, "false"), host=value)
                later["hostname"] = "device.example"
                result, = compare(baseline, later)
                self.assertEqual((result["matched"], result["unpaired_before"], result["unpaired_after"]),
                                 (0, 1, 1))
                summary = self.inventory_delta(baseline["report"], later["report"])["windows_oval_quality"]
                self.assertEqual(summary["excluded"][0]["code"], "context")
                self.assertNotIn("private", str(summary))

    def test_parent_name_uses_same_normalization_as_embedded_name(self):
        first = sample(row("alpha", 1, "unknown"), host="  СТЕНД.example. ")
        first["report"]["windows_oval"]["host"] = "стенд.example"
        for saved in ("СТЕНД.EXAMPLE.", "", None):
            later = sample(row("alpha", 1, "unknown"), host=saved)
            later["hostname"] = "стенд.example"
            self.assertEqual(compare(first, later)[0]["matched"], 1)
        # Case folding must not merge two distinct names in saved reports.
        first = sample(row("alpha", 1, "true"), host="straße.example")
        second = sample(row("alpha", 1, "true"), host="strasse.example")
        self.assertEqual(compare(first, second)[0]["matched"], 0)

    def test_invalid_values_never_enter_quality_totals(self):
        stats = AnswerQuality()
        for result in (None, [], "TRUE", "unavailable"):
            with self.assertRaises(ValueError):
                stats.record(result, "true")
            with self.assertRaises(ValueError):
                stats.record("true", result)
        for reason, n in (("invalid", -1), ("missing", True), ("other", 1)):
            with self.assertRaises(ValueError):
                stats.exclude(reason, 1, n)
        self.assertEqual(stats.summary(), AnswerQuality().summary())

    def test_quality_keeps_every_direction_and_never_contains_titles(self):
        # A different weight per cell catches transposition as well as lost answers.
        left, right = [], []
        for weight, (a, b) in enumerate(itertools.product(STATES, repeat=2), 1):
            for _ in range(weight):
                n = len(left) + 1
                left.append(row("alpha", n, a))
                right.append(row("alpha", n, b))
        source = sample(*left)["report"]
        target = sample(*reversed(right))["report"]
        delta = self.inventory_delta(source, target)
        q = delta["windows_oval_quality"]
        self.assertEqual(q["columns"], list(STATES))
        self.assertEqual([r["state"] for r in q["matrix"]], list(STATES))
        self.assertEqual([v for r in q["matrix"] for v in r["cells"]], list(range(1, 37)))
        self.assertEqual(q["matched"], 666)
        self.assertEqual(q["equal"] + q["changed"], q["matched"])
        self.assertEqual(q["opposite"], 9)
        self.assertEqual(q["to_unknown"], 12)
        self.assertEqual((q["unknown_after_true"], q["unknown_after_false"]), (3, 9))
        self.assertEqual(q["true_answers"], {
            "before": 21, "after": 96, "kept": 1, "changed": 20, "gained": 95,
            "destinations": [{"state": state, "count": i} for i, state in enumerate(STATES[1:], 2)],
        })
        self.assertEqual(q["same_unknown"], 15)
        self.assertFalse(q["excluded"])
        self.assertNotIn("private", json.dumps(q))
        self.assertNotIn("oval:fixture", json.dumps(q))
        self.assertEqual(delta["findings"], [])

    def test_archived_totals_distinguish_unknown_from_loss_of_a_boolean_answer(self):
        # Aggregate counts only. No source system, identifier or vulnerability input is needed.
        path = Path(__file__).resolve().parents[1] / "docs/acceptance/scanoval-matrix-qa33.json"
        archive = json.loads(path.read_text(encoding="utf-8-sig"))
        self.assertFalse(archive["same_state_proven"])
        stats = AnswerQuality()
        for a, counts in archive["total"]["independent_snapshot"]["matrix"].items():
            for b, count in counts.items():
                for _ in range(count):
                    stats.record(a, b)
        q = stats.summary()
        self.assertEqual((q["matched"], q["equal"], q["changed"]), (96178, 57557, 38621))
        self.assertEqual((q["boolean_equal"], q["opposite"]), (57529, 19))
        self.assertEqual((q["to_unknown"], q["same_unknown"], q["to_not_evaluated"]), (38108, 28, 355))
        self.assertEqual(sum(q["matrix"][0]["cells"][1:]), 86)
        self.assertEqual((q["unknown_after_true"], q["unknown_after_false"]), (71, 38037))
        self.assertEqual(q["true_answers"], {
            "before": 1343, "after": 1263, "kept": 1257, "changed": 86, "gained": 6,
            "destinations": [{"state": "false", "count": 13}, {"state": "unknown", "count": 71},
                             {"state": "not evaluated", "count": 2}],
        })

    def test_new_true_answers_are_not_subtracted_from_changes_in_the_other_direction(self):
        counts = AnswerQuality()
        counts.record("false", "true")
        counts.record("unknown", "true")
        counts.record("error", "true")
        counts.exclude("missing", 127, 0)
        self.assertEqual(counts.summary()["true_answers"], {
            "before": 0, "after": 3, "kept": 0, "changed": 0, "gained": 3, "destinations": [],
        })

    def test_invalid_duplicate_missing_and_conflict_counts_are_disjoint(self):
        a = row("alpha", 1, "true")
        invalid = dict(row("alpha", 2, "true"), result="malformed")
        old = sample(a, a, invalid, row("alpha", 3, "false"), row("beta", 4, "true"))["report"]
        new = sample(a, row("alpha", 2, "true"), row("alpha", 3, "false", kind="inventory"),
                     row("beta", 4, "unknown"))["report"]
        for x in old, new:
            x["windows_oval"]["evaluation"]["parts"][1]["results_sha256"] = "d" * 64
        for left, right, reverse in ((old, new, False), (new, old, True)):
            delta = self.inventory_delta(left, right)
            q = delta["windows_oval_quality"]
            self.assertEqual(q["matched"], 0)
            reasons = {r["code"]: (r["before"], r["after"]) for r in q["excluded"]}
            expected = {"invalid": (3, 0), "unmatched": (0, 2), "class": (1, 1), "conflict": (1, 1)}
            self.assertEqual(reasons, {k: v[::-1] if reverse else v for k, v in expected.items()})
            for side in ("before", "after"):
                self.assertEqual(sum(r[side] for r in q["excluded"]),
                                 sum(r["unpaired_" + side] for r in delta["windows_oval_comparison"]))

    def test_report_level_reasons_do_not_turn_exclusions_into_transitions(self):
        baseline = sample(row("alpha", 1, "true"))["report"]
        for code in ("context", "incomplete", "profile", "catalog", "missing"):
            with self.subTest(code=code):
                target = deepcopy(baseline)
                report = target["windows_oval"]
                if code == "context":
                    report["host"] = "another.example"
                elif code == "incomplete":
                    report["total"] = 3
                elif code == "profile":
                    report["evaluation"]["parts"][0]["rules_sha256"] = "c" * 64
                elif code == "catalog":
                    report["evaluation"]["definitions_sha256"] = "c" * 64
                else:
                    target.clear()
                q = self.inventory_delta(baseline, target)["windows_oval_quality"]
                self.assertEqual(q["matched"], 0)
                self.assertEqual([r["code"] for r in q["excluded"]], [code])
                self.assertEqual(q["excluded"][0]["before"], 1)
                self.assertEqual(q["excluded"][0]["after"], int(code != "missing"))

    def inventory_delta(self, before, after):
        # In-memory rows only. Neither storage nor a database is opened.
        db = MagicMock()
        records = [dict(sample(), operation_id=n, report={"host": "device.example", **payload})
                   for n, payload in enumerate((before, after), 1)]
        db.cursor.return_value.__enter__.return_value.__iter__.return_value = records
        runs = [{"id": n, "payload": {"mode": "inventory", "scope": ""},
                 "result": {"managed_inventory": {"scheduled": 1, "checked": 1}}} for n in (1, 2)]
        with patch.object(task_compare.snapshot_storage, "open_snapshot", side_effect=lambda record: record):
            return task_compare.compare_managed(db, 1, *runs)

    def test_nonzero_totals_survive_even_when_both_result_lists_are_empty(self):
        delta = self.inventory_delta({"windows_oval": {"total": 3, "results": []}},
                                     {"windows_oval": {"total": 4, "results": []}})
        self.assertEqual(delta["windows_oval_comparison"], [])
        self.assertEqual(delta["windows_oval_incomplete"], [
            {"asset": "192.0.2.100", "side": side, "declared": total, "observed": 0, "invalid_rows": False}
            for side, total in (("before", 3), ("after", 4))])
        self.assertEqual(delta["findings"], [])

    def test_incomplete_count_is_per_report_and_never_repeated_across_profiles(self):
        saved = sample(row("alpha", 1, "unknown", kind="inventory"),
                       row("beta", 2, "true", kind="inventory"))["report"]["windows_oval"]
        delta = self.inventory_delta({"windows_oval": dict(saved, total=2)}, {"windows_oval": dict(saved, total=3)})
        self.assertEqual(delta["windows_oval_incomplete"], [
            {"asset": "192.0.2.100", "side": "after", "declared": 3, "observed": 2, "invalid_rows": False}])
        self.assertEqual([(r["before"], r["after"], r["matched"]) for r in delta["windows_oval_comparison"]],
                         [(1, 1, 0), (1, 1, 0)])

    def test_empty_absent_and_complete_reports_do_not_create_warnings(self):
        saved = sample(row("alpha", 1, "unknown", kind="inventory"),
                       row("beta", 2, "true", kind="inventory"))["report"]["windows_oval"]
        for payload in ({}, {"windows_oval": None}, {"windows_oval": {}},
                        {"windows_oval": {"total": 0, "results": []}}, {"windows_oval": saved},
                        {"windows_oval": dict(saved, total=2)}):
            with self.subTest(payload=payload):
                self.assertNotIn("windows_oval_incomplete", self.inventory_delta(payload, payload))

    def test_damaged_lists_do_not_leak_values_or_hide_other_available_rows(self):
        first = {"total": True, "results": [row("alpha", 1, "unknown", kind="inventory")]}
        second = {"total": 0, "results": [], "policy_results": {"unexpected": "private"}}
        delta = self.inventory_delta({"windows_oval": first}, {"windows_oval": second})
        self.assertEqual(delta["windows_oval_incomplete"], [
            {"asset": "192.0.2.100", "side": "before", "declared": None, "observed": 1, "invalid_rows": False},
            {"asset": "192.0.2.100", "side": "after", "declared": 0, "observed": 0, "invalid_rows": True}])

    def test_nested_host_must_match_each_snapshot_even_when_both_nested_names_agree(self):
        for left, right in (("device.example", "other.example"), ("other", "other"),
                            (None, "device.example"), ("", "device.example"), (123, "device.example")):
            with self.subTest(left=left, right=right):
                a, b = sample(row("alpha", 1, "true")), sample(row("alpha", 1, "false"))
                a["report"]["windows_oval"]["host"] = left
                b["report"]["windows_oval"]["host"] = right
                item, = compare(a, b)
                self.assertEqual((item["matched"], item["opposite"]), (0, 0))
                self.assertEqual((item["unpaired_before"], item["unpaired_after"]), (1, 1))
        a["report"]["windows_oval"]["host"] = "DEVICE.EXAMPLE."
        self.assertEqual(compare(a, b)[0]["opposite"], 1)

    def test_per_profile_changes_include_policy_rows_without_adding_findings(self):
        a = sample(row("beta", 1, "unknown", instance="2"), row("alpha", 1, "true"),
                   row("alpha", 2, "not applicable", kind="inventory"), row("alpha", 4, "false"))
        b = sample(row("alpha", 1, "false", instance="2"), row("beta", 1, "unknown"),
                   row("alpha", 2, "not applicable", kind="inventory"), host="Device.Example.")
        for record, result in ((a, "error"), (b, "true")):
            record["report"]["windows_oval"]["policy_results"].append(row("alpha", 3, result, kind="patch"))
        initial = deepcopy((a, b))
        self.assertEqual(compare(a, b), [
            {"asset": "192.0.2.100", "profile": "alpha", "before": 4, "after": 3, "matched": 3,
             "changed": 2, "opposite": 1, "unresolved": 2, "unpaired_before": 1, "unpaired_after": 0},
            {"asset": "192.0.2.100", "profile": "beta", "before": 1, "after": 1, "matched": 1,
             "changed": 0, "opposite": 0, "unresolved": 1, "unpaired_before": 0, "unpaired_after": 0},
        ])
        self.assertEqual((a, b), initial)
        self.assertEqual(list(task_compare.windows_changes(a, b)), [])

    def test_never_match_ambiguous_origins_invalid_outcomes_or_ineligible_pairs(self):
        left = sample(row("alpha", 1, "true"))
        for field, value in (("version", "2"), ("version", 1), ("source_instance", "2"),
                             ("source_instance", ""), ("source_profile", "beta"), ("class", "inventory"),
                             ("source_profile", None), ("result", "other"), ("result", False), ("id", "x")):
            with self.subTest(field=field, value=value):
                right = deepcopy(left)
                right["report"]["windows_oval"]["results"][0][field] = value
                results = compare(left, right)
                self.assertEqual(sum(r["matched"] for r in results), 0)
                self.assertEqual(sum(r["unpaired_before"] for r in results), 1)
                self.assertEqual(sum(r["unpaired_after"] for r in results), 1)
        right = sample(row("alpha", 1, "true"), row("alpha", 1, "false", instance="2"))
        result, = compare(left, right)
        self.assertEqual((result["matched"], result["unpaired_after"]), (0, 2))
        for other in ("", "different.example"):
            right = sample(row("alpha", 1, "false"), host=other)
            self.assertEqual(compare(left, right)[0]["matched"], 0)
        self.assertEqual(compare(left, left, same_scope=False)[0]["matched"], 0)

    def test_metadata_is_validated_independently_in_each_profile(self):
        a = sample(row("alpha", 1, "true"), row("beta", 1, "true", instance="2"))
        for issue in ("rules", "signature", "same_output", "missing_parts", "duplicate_part"):
            with self.subTest(issue=issue):
                left, right = deepcopy(a), deepcopy(a)
                after = right["report"]["windows_oval"]
                parts = after["evaluation"]["parts"]
                after["results"][0]["result"] = "false"
                if issue == "rules":
                    parts[0]["rules_sha256"] = "c" * 64
                elif issue == "signature":
                    parts[0]["signature"] = {"profile": "beta"}
                elif issue == "same_output":
                    parts[0]["results_sha256"] = "c" * 64
                    left["report"]["windows_oval"]["evaluation"]["parts"][0]["results_sha256"] = "C" * 64
                elif issue == "missing_parts":
                    parts.pop(0)
                else:
                    parts.append(deepcopy(parts[0]))
                first, second = compare(left, right)
                self.assertEqual((first["matched"], first["opposite"], second["matched"]), (0, 0, 1))

    def test_legacy_missing_or_damaged_sources_do_not_silently_match(self):
        a = sample(row("alpha", 1, "false"))
        self.assertEqual(compare(None, None), [])
        self.assertEqual(compare(None, a)[0]["unpaired_after"], 1)
        self.assertEqual(compare(a, None)[0]["unpaired_before"], 1)
        for value in ({}, None, [], {"policy_results": None, "results": "invalid"}):
            with self.subTest(value=value):
                b = sample()
                b["report"]["windows_oval"] = value
                self.assertEqual(compare(a, b)[0]["unpaired_before"], 1)
        a["report"]["windows_oval"]["results"] = [None, {"result": "true"}]
        summary, = compare(a, a)
        self.assertEqual((summary["profile"], summary["matched"], summary["unpaired_before"]), ("", 0, 2))

    def test_declared_total_and_duplicates_across_result_lists_are_checked(self):
        a = sample(row("alpha", 1, "false"))
        for total in (0, False, True, 2, "1", None):
            with self.subTest(total=total):
                b = deepcopy(a)
                b["report"]["windows_oval"]["total"] = total
                self.assertEqual(compare(a, b)[0]["matched"], 0)
        b = deepcopy(a)
        b["report"]["windows_oval"]["policy_results"].append(row("alpha", 1, "false", kind="patch"))
        first, = compare(a, b)
        self.assertEqual((first["matched"], first["unpaired_after"]), (0, 2))

    def test_compare_managed_exposes_only_counts_for_stored_answers_and_keeps_unpaired_hosts(self):
        db = MagicMock()
        cursor = db.cursor.return_value.__enter__.return_value
        runs = [{"id": index, "payload": {"mode": "inventory", "scope": ""},
                 "result": {"managed_inventory": {"scheduled": 2, "checked": 2}}} for index in (1, 2)]
        a = sample(row("alpha", 1, "true"))
        b = sample(row("alpha", 1, "false"))
        c = sample(row("alpha", 1, "not evaluated"), asset="192.0.2.101")
        cursor.__iter__.return_value = [dict(a, id="a", operation_id=1), dict(b, id="b", operation_id=2),
                                       dict(c, id="c", operation_id=2)]
        with patch.object(task_compare.snapshot_storage, "open_snapshot", side_effect=lambda record: record):
            delta = task_compare.compare_managed(db, 1, *runs)
        self.assertEqual((delta["finding_count"], delta["oval"], delta["findings"]), (0, {}, []))
        self.assertEqual((delta["paired"], delta["skipped"]), (1, 1))
        first, second = delta["windows_oval_comparison"]
        quality = delta["windows_oval_quality"]
        self.assertEqual((quality["matched"], quality["opposite"]), (1, 1))
        self.assertEqual(quality["excluded"][0]["after"], 1)
        self.assertEqual((first["matched"], first["opposite"]), (1, 1))
        self.assertEqual((second["asset"], second["unpaired_after"]), ("192.0.2.101", 1))
        self.assertNotIn("private", str(delta))
