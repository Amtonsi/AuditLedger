import copy
import json
import unittest

from pydantic import ValidationError

from auditledger import applicability as core, applicability_demo
from auditledger.sources.base import CatalogError


def catalog_record(*, versions, **fields):
    return {
        "external_id": "CVE-2099-0001", "revision": "test-revision", "revision_label": "selection-1",
        "coverage": "selection", "sha256": "test-hash",
        "normalized": {"state": "PUBLISHED", "containers": [{
            "origin": "cna", "data": {"affected": [
                {"vendor": "Example Labs", "product": "ExampleServer", "platforms": ["windows"],
                 "defaultStatus": "unaffected", "versions": versions, **fields},
            ]},
        }]},
    }


class ApplicabilityTests(unittest.TestCase):
    def result(self, inventory, record=None):
        records = {record["external_id"]: record} if record else {}
        return core.evaluate(core.Inventory.model_validate(inventory), records)[0]

    def setUp(self):
        self.sample = applicability_demo.run("affected")["inventory"]

    def test_demo_requires_conditions_and_retains_evidence(self):
        results = [applicability_demo.run(scenario)["results"][0] for scenario in ("affected", "patched", "incomplete")]
        self.assertEqual([row["status"] for row in results], ["affected", "unaffected", "unknown"])
        self.assertEqual([row["evidence"]["conditions"][1]["actual"] for row in results], [False, True, None])
        product = self.sample["checks"][0]["product"]
        product["version"] = "2.4.6"
        self.assertEqual(self.result(self.sample)["status"], "affected")
        product["version"] = "2.4.7"
        self.assertEqual(self.result(self.sample)["reason"], "version_outside_rule")

    def test_cna_semver_conditions_and_provenance(self):
        check = self.sample["checks"][0]
        check["rule"] = None
        product = check["product"]
        product["platform"] = "Windows"
        versions = [{"version": "2.4.0-alpha", "lessThan": "2.4.7", "versionType": "semver", "status": "affected",
                     "changes": [{"at": "2.4.5-rc.2", "status": "unaffected"},
                                 {"at": "2.4.5-rc.10", "status": "affected"}]}]
        record = catalog_record(versions=versions)
        for actual, status in (("2.4.5-rc.1", "affected"), ("2.4.5-rc.2", "unaffected"),
                               ("2.4.5-rc.10+build53", "affected"), ("2.4.7", "unaffected")):
            with self.subTest(actual=actual):
                product["version"] = actual
                result = self.result(self.sample, record)
                self.assertEqual(result["status"], status)
                self.assertEqual(result["catalog"]["revision"], "test-revision")
        product["version"] = "2.4.1"
        self.assertEqual(self.result(self.sample, catalog_record(versions=versions, modules=["example"]))["reason"],
                         "catalog_conditions")
        self.assertEqual(self.result(self.sample, catalog_record(versions=[
            *versions, {"version": "2.4.1", "status": "unaffected"},
        ]))["status"], "unknown")
        self.assertEqual(self.result(self.sample, catalog_record(versions=[
            {**versions[0], "versionType": "custom"},
        ]))["status"], "unknown")
        product["origin"] = "distribution"
        self.assertEqual(self.result(self.sample, record)["reason"], "package_advisory")
        product["version"] = "2.4.1-2.el9_5"
        product["distribution"] = "Enterprise Linux 9.5"
        check["rule"] = {"vendor": product["vendor"], "product": product["product"], "platform": "Windows",
                         "origin": "distribution", "distribution": product["distribution"],
                         "version": product["version"], "version_type": "exact", "status": "unaffected",
                         "advisory": "Synthetic backport record"}
        self.assertEqual(self.result(self.sample, record)["status"], "unaffected")
        product["version"] += ".1"
        self.assertEqual(self.result(self.sample, record)["status"], "unknown")

    def test_partial_inventory_keeps_each_result_and_failed_inventory_masks_them(self):
        self.sample["completeness"] = "partial"
        self.sample["collection_detail"] = "Second product access denied"
        second = copy.deepcopy(self.sample["checks"][0])
        second["product"]["components"].clear()
        self.sample["checks"].append(second)
        inv = core.Inventory.model_validate(self.sample)
        self.assertEqual([row["status"] for row in core.evaluate(inv, {})], ["affected", "unknown"])
        self.sample["completeness"] = "failed"
        inv = core.Inventory.model_validate(self.sample)
        self.assertEqual([row["reason"] for row in core.evaluate(inv, {})], ["collection_failed"] * 2)

    def test_input_requires_real_booleans_and_valid_rules(self):
        self.assertEqual(core.parse(json.dumps(self.sample).encode("utf-8-sig")).asset, self.sample["asset"])
        for raw in (b'{"checks":[],"checks":[]}', b'{"checks":' + b'1' * 9000 + b'}'):
            with self.assertRaises(CatalogError):
                core.parse(raw)
        self.sample["checks"][0]["product"]["components"]["sample_feature"] = "false"
        with self.assertRaises(ValidationError):
            core.Inventory.model_validate(self.sample)
