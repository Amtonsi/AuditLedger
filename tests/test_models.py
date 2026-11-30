import json
import unittest

from pydantic import ValidationError

from auditledger.app import app, safe_cell
from auditledger.db import ROOT
from auditledger.model import Snapshot
from auditledger.queue import load_pack
from auditledger.training import snapshot


class ModelTests(unittest.TestCase):
    def test_contracts_match_runtime(self):
        for name, wire in (
            ("openapi.json", app.openapi()), ("snapshot-v1.schema.json", Snapshot.model_json_schema()),
        ):
            self.assertEqual(json.loads((ROOT / "contracts" / name).read_bytes()), wire)

    def test_snapshot_does_not_coerce_evidence(self):
        doc = snapshot("baseline").model_dump(mode="json")
        doc["facts"]["windows.firewall.public"]["value"] = "false"
        with self.assertRaises(ValidationError):
            Snapshot.model_validate(doc)

    def test_configuration_examples_are_versioned(self):
        pack = load_pack()
        self.assertEqual(len(pack["rules"]), 5)
        self.assertEqual(len({r["id"] for r in pack["rules"]}), 5)

    def test_csv_formula_escape(self):
        for value in ("=1+1", " +1", "\tfoo", "-4", "@any"):
            self.assertEqual(safe_cell(value), "'" + value)
        self.assertEqual(safe_cell("Нормальное название"), "Нормальное название")
