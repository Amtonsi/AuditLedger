"""A plain report must not be mistaken for a storage envelope on its next read."""
from copy import deepcopy
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from auditledger import managed_inventory, snapshot_storage
from auditledger.sources.base import CatalogError


def entry(index, report):
    outcome = {"asset": f"192.0.2.{index}", "hostname": f"sample-{index}", "platform": "windows",
               "transport": "offline", "status": "complete"}
    return outcome, report, SimpleNamespace(username="example")


class SnapshotReservedFieldTests(TestCase):
    def setUp(self):
        self.db = Mock()
        self.db.execute.return_value.fetchone.return_value = {"id": "sample-record"}
        self.result = {"received": 0, "outcomes": []}

    def store(self, batch):
        operation = {"project_id": "example", "id": "sample-operation"}
        with patch.object(snapshot_storage, "load_key", return_value=None), \
             patch.object(snapshot_storage, "seal", side_effect=AssertionError("plain reports only")):
            managed_inventory.store_batch(self.db, operation, self.result, batch)

    def assert_rejected_before_write(self, batch):
        original = deepcopy(batch)
        with self.assertRaises(CatalogError):
            self.store(batch)
        self.db.execute.assert_not_called()
        self.assertEqual(self.result, {"received": 0, "outcomes": []})
        self.assertEqual(batch, original)

    def test_validate_report_requires_an_object_without_the_reserved_field(self):
        for value in (None, False, 0, "", [], ["sample"], {"_at_rest": None}, {"_at_rest": "sample"}):
            with self.subTest(value=value), self.assertRaises(CatalogError):
                snapshot_storage.validate_report(value)

    def test_validate_report_preserves_ordinary_objects(self):
        for report in ({}, {"label": "_at_rest", "value": None, "metadata": {"_at_rest": {}}}):
            with self.subTest(report=report):
                original = deepcopy(report)
                snapshot_storage.validate_report(report)
                self.assertEqual(report, original)

    def test_reserved_field_is_rejected_by_presence_even_for_falsy_values(self):
        for value in (None, False, 0, "", [], {}, "sample"):
            with self.subTest(value=value):
                self.assert_rejected_before_write([entry(1, {"label": "one", "_at_rest": value})])

    def test_invalid_second_report_never_acknowledges_the_first(self):
        self.assert_rejected_before_write([
            entry(1, {"label": "one"}),
            entry(2, {"label": "two", "_at_rest": None}),
        ])

    def test_iterator_keeps_empty_outcome_and_counts_only_the_new_report(self):
        previous = {"status": "complete", "report": "earlier-record"}
        self.result = {"received": 1, "outcomes": [previous.copy()]}
        empty = entry(1, None)
        empty[0]["status"] = "failed"
        valid = entry(2, {"label": "two"})
        expected = [previous, empty[0].copy(), {**valid[0], "report": "sample-record"}]

        self.store(iter([empty, valid]))

        self.db.execute.assert_called_once()
        _, params = self.db.execute.call_args.args
        self.assertEqual(params[2], "192.0.2.2")
        self.assertEqual(params[7].obj, {"label": "two"})
        self.assertEqual(self.result, {"received": 2, "outcomes": expected})

    def test_nested_field_and_similarly_named_fields_survive_plain_storage(self):
        report = {"label": "one", "_at_rest_note": None, "at_rest": False,
                  "inventory": {"_at_rest": "sample", "items": [{"_at_rest": 0}]}}
        original = deepcopy(report)
        self.store([entry(1, report)])
        self.db.execute.assert_called_once()
        query, params = self.db.execute.call_args.args
        self.assertIn("INSERT INTO managed_inventory_snapshots", query)
        self.assertEqual(params[7].obj, original)
        self.assertEqual(self.result["received"], 1)
        self.assertEqual(self.result["outcomes"][0]["report"], "sample-record")
