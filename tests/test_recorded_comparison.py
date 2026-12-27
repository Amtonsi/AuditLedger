"""Pair recorded OVAL outcomes by source identity, independent of presentation."""
from copy import deepcopy
from datetime import datetime, timezone
import unittest

from auditledger import oval_compare


def entry(profile, display, result, *, source="1", version="1"):
    row = {"id": "oval:fixture:def:1", "version": version, "instance": display,
           "result": result, "title": "Sample", "references": []}
    if profile is not None:
        row.update(source_profile=profile, source_instance=source)
    return row


def report(*rows):
    return {"results": list(rows), "evaluation": {"parts": [
        {"profile": "alpha", "rules_sha256": "a" * 64},
        {"profile": "beta", "rules_sha256": "b" * 64},
    ]}}


class RecordedComparisonTests(unittest.TestCase):
    def test_cross_class_conflict_only_blocks_the_colliding_source(self):
        for field, kind in (("policy_results", "patch"), ("results", "inventory")):
            for reverse in (False, True):
                with self.subTest(field=field, reverse=reverse):
                    a = report(entry("alpha", "1", "true"), entry("beta", "2", "true"))
                    b = report(entry("alpha", "1", "false"), entry("beta", "2", "false"))
                    a.setdefault(field, []).append({**entry("alpha", "3", "false"), "class": kind})
                    rows, counts = oval_compare.compare(b, a) if reverse else oval_compare.compare(a, b)
                    self.assertEqual(counts, {"introduced" if reverse else "resolved": 1, "inconclusive": 1})
                    self.assertEqual([(r["source_profile"], r["reason"]) for r in rows],
                                     [("beta", ""), ("alpha", "duplicate")])

    def test_inconsistent_report_size_cannot_confirm_a_change(self):
        for field, value in (("total", 123), ("total", True), ("total", 1.0), ("policy_results", {})):
            with self.subTest(field=field, value=value):
                a = report(entry("alpha", "1", "true"))
                b = report(entry("alpha", "2", "false"))
                a[field] = value
                for pair in ((a, b), (b, a)):
                    rows, counts = oval_compare.compare(*pair)
                    self.assertEqual(counts, {"inconclusive": 1})
                    self.assertEqual(rows[0]["reason"], "incomplete")
                    self.assertEqual(oval_compare.recorded_summary(*pair, comparable=True)[0]["matched"], 0)

    def test_different_report_hosts_cannot_confirm_a_change(self):
        a = dict(report(entry("alpha", "1", "true")), host="one.example")
        b = dict(report(entry("alpha", "2", "false")), host="two.example")
        self.assertEqual(oval_compare.compare(a, b)[0][0]["reason"], "host")
        self.assertEqual(oval_compare.recorded_summary(a, b, comparable=True)[0]["matched"], 0)
        b["host"] = "ONE.EXAMPLE."
        self.assertEqual(oval_compare.compare(a, b)[1], {"resolved": 1})

    def test_standalone_assessments_retain_opaque_nonempty_identifiers(self):
        for name, expected in (("fixture", "resolved"), ("", "inconclusive"), ("   ", "inconclusive")):
            with self.subTest(name=name):
                a = {"results": [dict(entry(None, "1", "true"), id=name)]}
                b = {"results": [dict(entry(None, "1", "false"), id=name)]}
                self.assertEqual(oval_compare.compare(a, b)[1], {expected: 1})

    def test_malformed_keys_and_answers_do_not_confirm_or_break_a_report(self):
        for field, value in (("id", "invalid"), ("version", "0"), ("version", "01"),
                             ("result", []), ("result", None), ("result", {})):
            with self.subTest(field=field, value=value):
                a = report(entry("alpha", "1", "true"))
                b = report(entry("alpha", "1", "false"))
                for row in (a["results"][0], b["results"][0]):
                    row[field] = value
                    row.pop("title")
                    row.pop("references")
                rows, counts = oval_compare.compare(a, b)
                self.assertEqual(counts, {"inconclusive": 1})
                self.assertEqual((rows[0]["title"], rows[0]["references"]), ("", []))
                self.assertEqual(oval_compare.recorded_summary(a, b, comparable=True)[0]["matched"], 0)

    def test_chronology_keeps_fractional_digits_across_offsets_and_report_types(self):
        prefix = "2026-01-01T00:00:10"
        for earlier, later in (
            (prefix + "Z", prefix + ".0000001Z"),
            (prefix + "Z", prefix + ".0000000001Z"),
            (prefix + ".1234567891Z", "2025-12-31t16:00:10.1234567892-08:00"),
            (prefix + ".12z", "2026-01-01T05:30:10.1200000000000001+05:30"),
            (prefix + "Z", "2026-01-01t00:00:11z"),
            (prefix + "." + "0" * 5000 + "1Z", prefix + "." + "0" * 5000 + "2Z"),
            ("2016-12-31T23:59:59.9999999999Z", "2017-01-01T00:59:60+01:00"),
            ("2016-12-31T23:59:60.9Z", "2017-01-01T00:00:00Z"),
        ):
            for legacy in (True, False):
                def recorded(stamp, result):
                    value = report(entry("alpha", "1", result))
                    if legacy:
                        value = {"results": [entry(None, "1", result)], "completed_at": stamp}
                    else:
                        value["evaluation"]["facts_at"] = stamp
                    return value

                with self.subTest(later=later[:45], legacy=legacy):
                    old, new = recorded(later, "true"), recorded(earlier, "false")
                    rows, counts = oval_compare.compare(old, new)
                    self.assertEqual(counts, {"inconclusive": 1})
                    self.assertEqual(rows[0]["reason"], "chronology")
                    self.assertEqual(oval_compare.compare(new, old)[1], {"introduced": 1})

    def test_equivalent_offsets_and_fraction_padding_do_not_change_order(self):
        for a, b in (
            ("2026-01-01T00:00:00.1Z", "2025-12-31t20:30:00.100000000000-03:30"),
            ("2026-01-01T00:00:00Z", "2026-01-01t00:00:00.00000000z"),
        ):
            first, second = (oval_compare.evidence_time({"completed_at": value}) for value in (a, b))
            self.assertIsNotNone(first)
            self.assertEqual(first, second)

    def test_chronology_requires_a_valid_zoned_stamp_without_inventing_a_facts_date(self):
        for value in (None, False, "", "2026-01-01T20:20:00", "2026-01-01 20:20:00Z",
                      "2026-01-01T20:20:00.1+01:60", "2026-01-01T20:20:00,1Z", "2026-01-01T20:20:00.Z",
                      "2026-01-01T20:20:00+0100", "2026-01-01T20:20:60Z", "2026-02-29T00:00:00Z"):
            with self.subTest(stamp=value):
                self.assertIsNone(oval_compare.evidence_time({"completed_at": value}))
        for meta in ({"facts_at": None}, {"facts_sha256": "a" * 64}):
            self.assertIsNone(oval_compare.evidence_time({"completed_at": "2026-01-01T00:00:00Z", "evaluation": meta}))
        stamp = datetime(2026, 1, 1, microsecond=1, tzinfo=timezone.utc)
        self.assertIs(oval_compare.aware_timestamp(stamp), stamp)
        self.assertEqual(oval_compare.evidence_time({"completed_at": stamp}),
                         oval_compare.evidence_time({"completed_at": "2026-01-01T00:00:00.000001Z"}))

    def test_reordering_profiles_never_creates_a_change(self):
        baseline = report(entry("alpha", "1", "false"), entry("beta", "2", "true"))
        current = report(entry("beta", "1", "true"), entry("alpha", "2", "false"))
        current["evaluation"]["parts"].reverse()
        pristine = deepcopy([baseline, current])
        rows, counts = oval_compare.compare(baseline, current)
        self.assertEqual(counts, {"clear": 1, "persistent": 1})
        self.assertEqual([(s["source_profile"], s["instance"]) for s in rows], [("beta", "1"), ("alpha", "1")])
        self.assertEqual((rows[0]["before"]["instance"], rows[0]["after"]["instance"]), ("2", "1"))
        self.assertEqual([baseline, current], pristine)

    def test_preserve_reassigned_instance_and_block_only_changed_profile(self):
        baseline = report(entry("alpha", "3", "true", source="7"), entry("beta", "2", "false"))
        current = report(entry("alpha", "4", "false", source="7"), entry("beta", "2", "true"))
        current["evaluation"]["parts"][0]["rules_sha256"] = "d" * 64
        current["evaluation"]["parts"][1]["rules_sha256"] = "B" * 64
        rows, counts = oval_compare.compare(baseline, current)
        self.assertEqual(counts, {"inconclusive": 1, "introduced": 1})
        self.assertEqual((rows[1]["reason"], rows[1]["instance"]), ("catalogs", "7"))
        self.assertEqual(rows[0]["source_profile"], "beta")
        for profile in ("alpha", "beta"):
            self.assertEqual(sum(row["source_profile"] == profile for row in rows), 1)

    def test_different_origins_are_not_linked_by_a_display_number(self):
        old = report(entry("alpha", "1", "true"))
        for profile in ("beta", None):
            with self.subTest(profile=profile):
                new = report(entry(profile, "1", "false"))
                rows, counts = oval_compare.compare(old, new)
                self.assertEqual(counts, {"inconclusive": 2})
                self.assertTrue(all(row["reason"] == "origin" for row in rows))
                self.assertTrue(all((row["before"] is None) != (row["after"] is None) for row in rows))

    def test_conflicting_duplicates_never_silently_replace_a_result(self):
        first = entry("alpha", "1", "true")
        conflict = entry("alpha", "2", "false")
        after = report(entry("alpha", "1", "false"))
        for a, b in ((first, conflict), (conflict, first), (first, deepcopy(first))):
            with self.subTest(older=[a["result"], b["result"]]):
                rows, counts = oval_compare.compare(report(a, b), after)
                self.assertEqual(counts, {"inconclusive": 3})
                self.assertTrue(all(row["reason"] == "duplicate" for row in rows))
                self.assertCountEqual([row["before"] for row in rows if row["before"]], [a, b])
                self.assertEqual([row["after"] for row in rows if row["after"]], after["results"])

    def test_profile_metadata_must_be_unambiguous_for_a_change(self):
        old = report(entry("alpha", "1", "true"))
        for bad in ([], None, [{}], [{"profile": "alpha"}], [{"profile": "alpha", "rules_sha256": "x"}],
                    old["evaluation"]["parts"] * 2):
            with self.subTest(parts=bad):
                new = report(entry("alpha", "1", "false"))
                new["evaluation"]["parts"] = bad
                rows, counts = oval_compare.compare(old, new)
                self.assertEqual(counts, {"inconclusive": 1})
                self.assertEqual(rows[0]["reason"], "catalogs")

    def test_invalid_source_identity_does_not_fall_back_to_display_instance(self):
        for bad in ({"source_profile": None}, {"source_profile": ""}, {"source_profile": " alpha "},
                    {"source_instance": None}, {"source_instance": "0"}, {"source_instance": 1}):
            with self.subTest(origin=bad):
                old = report({**entry("alpha", "1", "true"), **bad})
                new = report({**entry("alpha", "1", "false"), **bad})
                rows, counts = oval_compare.compare(old, new)
                self.assertEqual(counts, {"inconclusive": 2})
                self.assertEqual({r["reason"] for r in rows}, {"origin"})

    def test_facts_dates_from_combined_reports_take_precedence(self):
        old = report(entry("alpha", "2", "true"))
        new = report(entry("alpha", "2", "false"))
        old["evaluation"]["facts_at"] = "2026-10-02T14:00:00+04:00"
        new["evaluation"]["facts_at"] = "2026-10-02T09:50:00Z"
        rows, counts = oval_compare.compare(old, new)
        self.assertEqual(counts, {"inconclusive": 1})
        self.assertEqual(rows[0]["reason"], "chronology")

    def test_missing_origin_cannot_be_disguised_as_a_single_profile(self):
        row = entry(None, "2", "true")
        report_digest = {"alpha": "a" * 64, "beta": "b" * 64}
        current = {"results": [entry(None, "2", "false")]}
        cases = [
            {"results": [row], "evaluation": {"mode": "windows-recorded"}, "results_sha256": report_digest},
            {"results": [entry("alpha", "1", "true"), row]},
            {"results": [row], "policy_results": [entry("alpha", "1", "true")]},
            report(entry("alpha", "2", "true", source="1")),
        ]
        for index, older in enumerate(cases):
            with self.subTest(index=index):
                rows, counts = oval_compare.compare(older, current)
                self.assertEqual(counts["resolved"], 0)
                self.assertEqual(counts["inconclusive"], len(older["results"]) + 1)
                self.assertTrue(all(row["reason"] == "origin" for row in rows))

    def test_invalid_or_one_sided_revision_is_inconclusive(self):
        for before, after in (({"definitions_sha256": "a" * 64}, {}), ({"definitions_sha256": "x"}, {"definitions_sha256": "x"}),
                              ({"definitions_sha256": "a" * 64}, {"definitions_sha256": 123}), (None, {})):
            with self.subTest(metadata=(before, after)):
                old = {"evaluation": before, "results": [entry(None, "1", "true")]}
                new = {"evaluation": after, "results": [entry(None, "1", "false")]}
                changes, counts = oval_compare.compare(old, new)
                self.assertEqual(counts, {"inconclusive": 1})
                self.assertEqual(changes[0]["reason"], "catalogs")

    def test_inconsistent_parts_must_not_confirm_either_a_match_or_a_change(self):
        for result in ("false", "true"):
            old = report(entry("alpha", "1", "true"))
            for issue in ("unknown_profile", "repeated", "signature", "digest"):
                with self.subTest(issue=issue, after=result):
                    new = report(entry("alpha", "1", result))
                    parts = new["evaluation"]["parts"]
                    if issue == "unknown_profile":
                        parts.pop(0)
                    elif issue == "repeated":
                        parts.append(deepcopy(parts[0]))
                    elif issue == "signature":
                        parts[0]["signature"] = {"profile": "beta"}
                    else:
                        new["results_sha256"] = {"alpha": "d" * 64}
                        parts[0]["results_sha256"] = "e" * 64
                    changes, counts = oval_compare.compare(old, new)
                    self.assertEqual(counts, {"inconclusive": 1})
                    self.assertEqual(changes[0]["reason"], "catalogs")

    def test_disagreeing_rows_from_the_same_result_are_not_a_transition(self):
        old = report(entry("alpha", "1", "true"))
        new = report(entry("alpha", "1", "false"))
        for value, digit in ((old, "c"), (new, "C")):
            value["results_sha256"] = {"alpha": digit * 64}
            value["evaluation"]["parts"][0]["results_sha256"] = digit * 64
        rows, counts = oval_compare.compare(old, new)
        self.assertEqual(counts, {"inconclusive": 1})
        self.assertEqual(rows[0]["reason"], "conflict")

    def test_unprofiled_legacy_reports_keep_compared_versions_and_digest_case(self):
        old, new = ({"results": [entry(None, "3", result)], "evaluation": {"definitions_sha256": h * 64}}
                    for result, h in (("true", "a"), ("false", "A")))
        rows, counts = oval_compare.compare(old, new)
        self.assertEqual(counts, {"resolved": 1})
        self.assertEqual(rows[0]["instance"], "3")
        self.assertNotIn("source_profile", rows[0])
