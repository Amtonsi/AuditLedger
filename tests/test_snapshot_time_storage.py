"""Only synthetic timestamps, in-memory rows and mocked SQL calls."""
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from auditledger import app, managed_inventory, server_ui, snapshot_time
from auditledger.model import canonical, sha256


PROJECT = UUID(int=1)
BEFORE = UUID(int=2)
RECEIVED = datetime(2026, 1, 3, tzinfo=timezone.utc)


class SnapshotStorageTimeTests(TestCase):
    def test_split_and_display_keep_windows_ticks_and_normalize_utc_dates(self):
        for value, micros, tail, display in (
            ("2026-01-02T10:00:00Z", "000000", 0, ""),
            ("2026-01-02T10:00:00.005Z", "005000", 0, ".005"),
            ("2026-01-02T10:00:00.123450Z", "123450", 0, ".123450"),
            ("2026-01-02T10:00:00.0000001Z", "000000", 100, ".000000100"),
            ("2026-01-02T13:00:00.00000020+03:00", "000000", 200, ".000000200"),
            ("20260101t230000,123456789-1100", "123456", 789, ".123456789"),
            ("2026-01-02T10:00:00.999999999Z", "999999", 999, ".999999999"),
        ):
            with self.subTest(value=value):
                stamp, remainder = snapshot_time.storage_time(value)
                self.assertEqual(stamp, f"2026-01-02T10:00:00.{micros}Z")
                self.assertEqual(remainder, tail)
                self.assertEqual(snapshot_time.facts_at_iso(datetime.fromisoformat(stamp), remainder),
                                 f"2026-01-02T10:00:00{display}Z")

    def test_all_remainders_keep_their_order_before_a_second_boundary(self):
        whole = "2026-01-02T10:00:00.999999"
        keys = [snapshot_time.storage_time(f"{whole}{n:03d}Z") for n in range(1000)]
        self.assertEqual(keys, [(whole + "Z", n) for n in range(1000)])
        self.assertLess(keys[-1], snapshot_time.storage_time("2026-01-02T10:00:01Z"))
        local = datetime.fromisoformat("2026-01-02T07:00:00.999999-03:00")
        for n in range(1000):
            expected = f"{whole}{n:03d}Z" if n else whole + "Z"
            self.assertEqual(snapshot_time.facts_at_iso(local, n), expected)

    def test_unrecognized_timestamp_stays_unchanged(self):
        for value in (None, "", "invalid", "2026-01-02T10:00:00", "2026-01-02T10:00:00.1+03:75",
                      "0001-01-01T00:00:00+01:00", "2026-01-02T10:00:00.1234567891Z", RECEIVED):
            with self.subTest(value=value):
                self.assertEqual(snapshot_time.storage_time(value), (value, 0))

    def test_storage_keeps_the_signed_timestamp_even_when_the_report_is_sealed(self):
        for encrypted in (True, False):
            with self.subTest(encrypted=encrypted):
                db = Mock()
                db.execute.return_value.fetchone.return_value = {"id": BEFORE}
                report = {"facts_captured_at": "2026-01-02T13:00:00.123456789+03:00"}
                expected = canonical(report)
                outcome = {"asset": "192.0.2.1", "platform": "windows", "hostname": "sample",
                           "transport": "offline"}
                with patch.object(managed_inventory.snapshot_storage, "load_key", return_value=encrypted), \
                     patch.object(managed_inventory.snapshot_storage, "seal", return_value={"sealed": True}):
                    managed_inventory.store_batch(db, {"project_id": PROJECT, "id": BEFORE},
                                                  {"received": 0, "outcomes": []},
                                                  [(outcome, report, SimpleNamespace(username="demo"))])
                query, params = db.execute.call_args.args
                self.assertIn("facts_captured_at, facts_submicro_ns", query)
                self.assertEqual(params[-2:], ("2026-01-02T10:00:00.123456Z", 789))
                self.assertEqual(params[8], sha256(expected))
                self.assertEqual(params[7].obj, {"sealed": True} if encrypted else report)
                self.assertEqual(canonical(report), expected)


def sample_row(index=1, origin=None):
    return {"id": UUID(int=index), "origin_snapshot_id": origin, "captured_at": RECEIVED,
            "facts_captured_at": datetime.fromisoformat("2026-01-02T13:00:00+03:00"), "facts_submicro_ns": 100}


class SnapshotListTimeTests(TestCase):
    def test_display_does_not_modify_received_rows_or_expose_internal_fields(self):
        row = sample_row()
        before = row.copy()
        result, = managed_inventory.snapshot_list_rows([row])
        self.assertEqual(row, before)
        self.assertNotIn("facts_submicro_ns", result)
        self.assertNotIn("facts_captured_at", result)
        self.assertEqual(result["facts_at_iso"], "2026-01-02T10:00:00.000000100Z")

    def inventory(self, *, history=False, sort="recent"):
        rows = [sample_row(i) for i in range(1, 52)]
        rows[1].update(facts_captured_at=None, facts_submicro_ns=0)
        if history:
            rows[2]["origin_snapshot_id"] = rows[0]["id"]
        with patch.object(server_ui, "connect") as connect, patch.object(server_ui.auth, "access"), \
             patch.object(app, "context") as context:
            db = connect.return_value.__enter__.return_value
            db.execute.return_value.fetchall.return_value = rows
            server_ui.inventory_page(None, PROJECT, {}, before=BEFORE, q="sample", subnet="192.0.2.1/24",
                                     history=history, sort=sort)
            query, params = db.execute.call_args.args
            sql = " ".join(query.as_string().split())
            response = context.call_args.kwargs
        self.assertEqual((params["project"], params["before"], params["subnet"], params["search"]),
                         (PROJECT, BEFORE, "192.0.2.0/24", "sample"))
        self.assertIn("anchor.project_id = s.project_id", sql)
        self.assertEqual(len(response["rows"]), 50)
        self.assertEqual(response["next_page"], UUID(int=50))
        self.assertEqual(response["rows"][0]["captured_at"], RECEIVED)
        self.assertEqual(response["rows"][0]["facts_at_iso"], "2026-01-02T10:00:00.000000100Z")
        self.assertIsNone(response["rows"][1]["facts_at_iso"])
        if history:
            self.assertIsNone(response["rows"][2]["facts_at_iso"])
        return sql

    def test_current_order_cursor_and_history_use_their_respective_time(self):
        current = self.inventory()
        self.assertIn("origin_snapshot_id IS NULL", current)
        self.assertIn("ORDER BY asset, coalesce(facts_captured_at, captured_at) DESC, facts_submicro_ns DESC, "
                      "captured_at DESC, id DESC", current)
        self.assertIn("(coalesce(s.facts_captured_at, s.captured_at), s.facts_submicro_ns, s.captured_at, s.id) < "
                      "(coalesce(anchor.facts_captured_at, anchor.captured_at), anchor.facts_submicro_ns, "
                      "anchor.captured_at, anchor.id)", current)
        self.assertIn("ORDER BY coalesce(s.facts_captured_at, s.captured_at) DESC, s.facts_submicro_ns DESC, "
                      "s.captured_at DESC, s.id DESC LIMIT 51", current)
        history = self.inventory(history=True)
        self.assertIn("(s.captured_at, s.id) < (anchor.captured_at, anchor.id)", history)
        self.assertIn("ORDER BY s.captured_at DESC, s.id DESC LIMIT 51", history)
        self.assertNotIn("DISTINCT ON", history)

    def test_subnet_cursor_in_current_view_survives_a_replacement_at_the_page_boundary(self):
        for sort, op in (("subnet_asc", ">"), ("subnet_desc", "<")):
            self.assertIn(f"s.asset {op} anchor.asset", self.inventory(sort=sort))
            self.assertIn(f"(s.asset, s.captured_at, s.id) {op} (anchor.asset, anchor.captured_at, anchor.id)",
                          self.inventory(sort=sort, history=True))

    def test_managed_reports_keep_received_time_and_show_the_same_fact_order(self):
        with patch.object(app, "connect") as connect, patch.object(app.auth, "access"), \
             patch.object(app, "context") as context:
            db = connect.return_value.__enter__.return_value
            db.execute.return_value.fetchone.return_value = {"training": True}
            db.execute.return_value.fetchall.side_effect = [[], [sample_row()]]
            app.node_reports_page(None, PROJECT, {}, asset="sample")
            query, params = db.execute.call_args.args
            self.assertEqual(params, {"project": PROJECT, "asset": "sample"})
            self.assertIn("ORDER BY coalesce(s.facts_captured_at, s.captured_at) DESC, s.facts_submicro_ns DESC, "
                          "s.captured_at DESC, s.id DESC LIMIT 20", " ".join(query.as_string().split()))
            row = context.call_args.kwargs["managed_reports"][0]
            self.assertEqual(row["captured_at"], RECEIVED)
            self.assertEqual(row["facts_at_iso"], "2026-01-02T10:00:00.000000100Z")
