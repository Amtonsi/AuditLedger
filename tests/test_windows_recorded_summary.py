"""Compare stored Windows answers separately from vulnerability findings."""
from copy import deepcopy
from unittest.mock import MagicMock, patch
import unittest

from auditledger import task_compare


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
        self.assertEqual((first["matched"], first["opposite"]), (1, 1))
        self.assertEqual((second["asset"], second["unpaired_after"]), ("192.0.2.101", 1))
        self.assertNotIn("private", str(delta))
