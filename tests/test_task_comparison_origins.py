"""Compare synthetic managed snapshots using only saved status labels."""
from unittest import TestCase
from unittest.mock import MagicMock, patch
from uuid import UUID

from auditledger import oval_compare, snapshot_storage, task_compare
from auditledger.model import canonical, sha256

PLATFORMS = (("windows", task_compare.windows_changes), ("linux", task_compare.linux_changes))


def snapshot(identifier, confirmed, origin=None, platform="windows"):
    report = {"host": "host.example", "facts_captured_at": "2026-01-01T00:00:00Z"}
    if platform == "linux":
        report["linux_oval"] = {
            "evaluation": {"definitions_sha256": "c" * 64},
            "results": [{"id": "fixture", "instance": "1", "version": "1", "title": "Example",
                         "references": [], "result": "true" if confirmed else "false"}],
        }
    else:
        item = {"id": "fixture", "product": "Example", "vendor": "Example", "scope": "application"}
        report["audit"] = {"catalogs": {"cve": {"content_sha256": "c" * 64}}}
        if confirmed:
            report["audit"]["vulnerability_matches"] = [{**item, "applicability": {"status": "confirmed"}}]
        else:
            report["audit"]["applicability_review"] = [{**item, "status": "not_applicable"}]
    return {"id": identifier, "origin_snapshot_id": origin, "platform": platform,
            "asset": "192.0.2.1", "report": report}


class ManagedComparisonOrigins(TestCase):
    def test_reassessment_does_not_confirm_a_node_change_in_either_direction(self):
        for platform, changes in PLATFORMS:
            original = snapshot(UUID(int=10), True, platform=platform)
            reassessed = snapshot(UUID(int=11), False, str(original["id"]).upper(), platform)
            another = snapshot(UUID(int=12), True, original["id"], platform)
            for first, second in ((original, reassessed), (reassessed, original), (reassessed, another)):
                with self.subTest(platform=platform, first=first["id"], second=second["id"]):
                    row, = changes(first, second)
                    self.assertEqual(row["status"], "inconclusive")
                    self.assertEqual(row["reason"], oval_compare.REASONS["same_snapshot"])

    def test_different_originals_and_unchanged_results_keep_their_status(self):
        for platform, changes in PLATFORMS:
            original = snapshot(UUID(int=10), True, platform=platform)
            for origin in (None, UUID(int=15)):
                with self.subTest(platform=platform, origin=origin):
                    other = snapshot(UUID(int=11), False, origin, platform)
                    self.assertEqual(next(changes(original, other))["status"], "resolved")
                    self.assertEqual(next(changes(other, original))["status"], "introduced")
            repeated = snapshot(UUID(int=12), True, original["id"], platform)
            self.assertEqual(next(changes(original, repeated))["status"], "persistent")
            clear = snapshot(UUID(int=13), False, platform=platform)
            repeated = snapshot(UUID(int=14), False, clear["id"], platform)
            self.assertEqual(list(changes(clear, repeated)), [])

    @patch.dict("os.environ", {snapshot_storage.REQUIRED_SETTING: "0"})
    def test_run_summary_uses_stored_uuids_and_preserves_origin(self):
        for platform, _ in PLATFORMS:
            with self.subTest(platform=platform):
                original = snapshot(UUID(int=10), True, platform=platform)
                reassessed = snapshot(UUID(int=11), False, original["id"], platform)
                runs = []
                for index, row in enumerate((original, reassessed), 1):
                    row.update(operation_id=UUID(int=index), sha256=sha256(canonical(row["report"])))
                    runs.append({"id": row["operation_id"], "task_id": UUID(int=3), "created_at": index,
                                 "payload": {}, "result": {"managed_inventory": {
                                     "outcomes": [{"asset": row["asset"], "status": "complete"}]}}})
                db = MagicMock()
                db.cursor.return_value.__enter__.return_value.__iter__.return_value = [original, reassessed]
                delta = task_compare.compare(db, UUID(int=4), *runs)
                self.assertEqual(delta["oval"], {"inconclusive": 1})
                self.assertEqual((delta["paired"], delta["skipped"], delta["finding_count"]), (1, 0, 1))
                finding, = delta["findings"]
                self.assertEqual(finding["reason"], oval_compare.REASONS["same_snapshot"])
                self.assertEqual(finding["before_provenance"]["id"], str(original["id"]))
                self.assertEqual(finding["after_provenance"]["origin_id"], str(original["id"]))
                self.assertEqual(finding["after_provenance"]["id"], str(reassessed["id"]))

    def test_existing_reasons_take_precedence_over_common_origin(self):
        for platform, changes in PLATFORMS:
            original = snapshot(UUID(int=10), True, platform=platform)
            for reason in ("unavailable", "identity", "scope", "catalogs", "chronology"):
                with self.subTest(platform=platform, reason=reason):
                    current = snapshot(UUID(int=11), False, original["id"], platform)
                    report = current["report"]
                    if reason == "unavailable":
                        current = None
                    elif reason == "identity":
                        report["host"] = "another.example"
                    elif reason == "catalogs":
                        if platform == "windows":
                            report["audit"]["catalogs"] = {}
                        else:
                            report["linux_oval"]["evaluation"] = {}
                    elif reason == "chronology":
                        report["facts_captured_at"] = "2025-01-01T00:00:00Z"
                        if platform == "linux":
                            for item in (original["report"], report):
                                item["linux_oval"]["completed_at"] = item["facts_captured_at"]
                    row, = changes(original, current, same_scope=reason != "scope")
                    self.assertEqual(row["status"], "inconclusive")
                    self.assertEqual(row["reason"], task_compare.MANAGED_REASONS[reason])
