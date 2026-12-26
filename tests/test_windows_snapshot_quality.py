"""Synthetic import coverage, with no actual machine data or scanner results."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from scripts.acceptance import check_windows_snapshot as quality


class WindowsSnapshotQualityTests(TestCase):
    def test_aliases_share_a_view_and_conflicts_only_invalidate_that_view(self):
        found = {"status": "complete", "value": "private", "type": "reg_sz", "windows_view": "64_bit"}
        absent = {"status": "absent", "windows_view": "32_bit"}
        first = r"HKEY_LOCAL_MACHINE\Software\Example!Path"
        second = r"HKEY_LOCAL_MACHINE\Software\Example!path"
        rows = {first: [found, absent], second: [found.copy(), absent.copy()]}
        self.assertEqual(quality.view_counts(rows), [
            {"windows_view": "64_bit", "present": 1, "absent": 0, "unavailable": 0},
            {"windows_view": "32_bit", "present": 0, "absent": 1, "unavailable": 0},
        ])
        rows[second][0]["value"] = "different"
        self.assertEqual(quality.view_counts(rows), [
            {"windows_view": "64_bit", "present": 0, "absent": 0, "unavailable": 1},
            {"windows_view": "32_bit", "present": 0, "absent": 1, "unavailable": 0},
        ])

    def test_rejects_previous_decisions_file_walk_continuations_and_missing_evidence(self):
        for value in (
            {"report": {"platform": "windows", "windows_oval": {"results": []}}},
            {"format": "auditledger-windows-offline/1", "platform": "windows", "inventory": {}},
            {"format": "auditledger-windows-offline/1", "platform": "windows",
             "inventory": {"registry_facts": {"field": []}}, "file_walk_only": True,
             "captured_at": "2026-01-01T00:00:00Z"},
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                quality.inventory(json.dumps(value).encode())
        with self.assertRaises(ValueError):
            quality.inventory(b'{"inventory":{},"inventory":{}}')

    def test_rejects_raw_fields_and_invalid_coverage(self):
        coverage = {"available": 3, "incomplete": 0, "missing": 1, "diagnostics": {"gaps": {"file": 1}}}
        self.assertEqual(quality.projection(coverage), coverage)
        for invalid in ({"examples": ["private"]}, {"available": True}, {"incomplete": -1}, {"missing": 0},
                        {"diagnostics": {"gaps": {"untrusted": 1}}}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                quality.projection({**coverage, **invalid})

    def test_impossible_object_totals_cannot_be_reported_as_coverage(self):
        groups = {"confirmed_absent": 2, "not_applicable": 1, "error": 1, "partial": 1,
                  "not_collected": 0, "mentions_error": 1, "mentions_absence": 1,
                  "gaps": {"registry": 2, "file": 1}}
        counts = {"available": 3, "missing": 1, "incomplete": 2, "diagnostics": groups}
        # The same error may mention both an absent and a failed dependency.
        self.assertEqual(quality.projection(counts), counts)
        for change in ({"confirmed_absent": 3}, {"not_applicable": 2}, {"not_collected": 1},
                       {"partial": 0}, {"mentions_error": 2}, {"mentions_absence": 2}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                quality.projection({**counts, "diagnostics": {**groups, **change}})

    def test_both_parsers_must_agree_and_untrusted_free_text_is_never_copied(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "source.json"
            fields = {r"HKEY_LOCAL_MACHINE\Software\Example!Name": [
                {"status": "complete", "type": "reg_sz", "windows_view": "64_bit", "value": "private-value"}]}
            snapshot = {"format": "auditledger-windows-offline/1", "platform": "windows",
                        "inventory": {"registry_facts": fields, "host": "PRIVATE", "platform": "windows",
                                      "os": "Windows 11", "release": "10.0.22631", "build": "22631",
                                      "architecture": "x64", "role": "workstation", "software_coverage": {}},
                        "captured_at": "2026-01-01T00:00:00Z"}
            sample = {"files": [{"path": "private-value"}], "folders": [{"status": "unavailable"}]}
            snapshot["sections"] = {"system_files": {"status": "collected",
                                                     "value": {"status": "collected", "value": sample}}}
            path.write_bytes(json.dumps(snapshot).encode())
            exe = root / "test-bin"
            exe.touch()
            summary = {"snapshot_sha256": quality.sha(path.read_bytes()), "registry_records": 1,
                       "registry_views": quality.view_counts(fields), "audit_incomplete": True,
                       "system_files": {"files": 1, "folders": 1},
                       "audit_sections": {"collected": 1, "partial": 1, "unavailable": 15},
                       "profiles": [], "extra": "private-value"}

            def native(command, *, cwd, **kwargs):
                self.assertEqual({p.name for p in cwd.iterdir()}, {"snapshot.json"})
                (cwd / "quality.json").write_text(json.dumps(summary), encoding="utf-8")

            with mock.patch.object(quality.subprocess, "run", side_effect=native):
                report = quality.check(path, exe)
                self.assertTrue(report["audit_incomplete"])
                self.assertNotIn("private-value", json.dumps(report))
                self.assertEqual(report["system_files"], {"files": 1, "folders": 1})
                for updates in ({"registry_records": True}, {"registry_records": 1.0},
                                {"registry_views": [{**summary["registry_views"][0], "present": True}]},
                                {"audit_sections": {"partial": 1}},
                                {"audit_sections": {"partial": 2, "unavailable": 15}},
                                {"audit_sections": {"collected": 1, "partial": 1, "unavailable": 14, "other": 1}}):
                    with self.subTest(updates=updates), mock.patch.dict(summary, updates), self.assertRaises(ValueError):
                        quality.check(path, exe)
                summary["system_files"]["files"] = 0
                with self.assertRaisesRegex(ValueError, "imports"):
                    quality.check(path, exe)
                summary["system_files"]["files"] = 1
                summary["registry_records"] = 0
                with self.assertRaisesRegex(ValueError, "imports"):
                    quality.check(path, exe)
