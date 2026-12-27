"""Round trips through the Windows folder reader using only artificial JSON."""

import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from auditledger import fleet_publish, folder_snapshots, windows_legacy
from auditledger.model import canonical
from auditledger.sources.base import CatalogError


TIMES = json.loads((Path(__file__).resolve().parents[1] / "server/tests/fixtures/snapshot-time.json").read_bytes())


def modern():
    return {
        "format": folder_snapshots.COLLECTOR, "platform": "windows", "sections": {},
        "inventory": {
            "platform": "windows", "host": "fixture", "os": "Microsoft Windows 10 Pro",
            "release": "10.0.19045", "build": "19045", "revision": 4000,
            "architecture": "64-bit", "role": "workstation", "product_type": 1,
        },
    }


def legacy():
    return {
        "format": windows_legacy.COLLECTOR, "platform": "windows", "host": "fixture",
        "os": "Windows XP Professional", "role": "workstation", "architecture": "x86",
        "release": "5.1.2600", "build": "2600", "service_pack": 3,
        "software": [], "updates": [], "services": [], "local_accounts": [],
        "coverage": {"registry32": "collected", "updates": "collected",
                     "services": "partial", "local_accounts": "partial"},
    }


class FolderSnapshotRoundTripTests(TestCase):
    def setUp(self):
        self.file = Path(self.enterContext(TemporaryDirectory())) / "fixture.json"
        for method in ("describe_ports", "findings"):
            self.enterContext(mock.patch.object(folder_snapshots.windows_audit, method, return_value=[]))

    def read(self, document, expected=None):
        payload = canonical(document)
        self.file.write_bytes(payload)
        report = folder_snapshots.parse(self.file.read_bytes(), "192.0.2.13", expected)
        self.assertEqual(self.file.read_bytes(), payload)
        return report

    def test_capture_time_round_trips_without_precision_or_zone_changes(self):
        for fixture in (modern, legacy):
            for original, normalized in TIMES["valid"]:
                with self.subTest(format=fixture.__name__, original=original):
                    first = self.read({**fixture(), "captured_at": original})
                    self.assertEqual(first.get("facts_captured_at"), normalized)
                    second = self.read({**fixture(), "captured_at": first["facts_captured_at"]})
                    self.assertEqual(second["facts_captured_at"], normalized)

    def test_unknown_time_is_not_invented(self):
        for fixture in (modern, legacy):
            for extra in ({}, {"captured_at": None}):
                with self.subTest(format=fixture.__name__, extra=extra):
                    self.assertNotIn("facts_captured_at", self.read({**fixture(), **extra}))

    def test_a_single_future_tick_is_rejected_before_publication(self):
        self.file.write_bytes(canonical({**modern(), "captured_at": "2026-01-02T12:00:00.0000001Z"}))
        with mock.patch.object(fleet_publish, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime(2026, 1, 2, 12, tzinfo=timezone.utc)
            with self.assertRaisesRegex(CatalogError, "свежей даты сбора"):
                fleet_publish.publish(self.file, self.file.parent, "windows", folder_snapshots.FORMAT,
                                      address="192.0.2.13", signing_key=self.file.parent / "unused",
                                      project="example", source_id="local", expected_hostname="fixture")

    def test_utf8_bom_is_decoded_once_and_duplicate_json_keys_are_rejected(self):
        raw = canonical(modern())
        for payload in (raw, b"\xef\xbb\xbf" + raw):
            self.assertEqual(folder_snapshots.parse(payload, "192.0.2.13")["host"], "fixture")
        for payload in (b"\xef\xbb\xbf" * 2 + raw,
                        b'{"platform":"other",' + raw[1:],
                        raw.replace(b'"host":', br'"h\u006fst":"OTHER","host":', 1)):
            with self.subTest(payload=payload[:20]), self.assertRaises(CatalogError):
                folder_snapshots.parse(payload, "192.0.2.13")

    def test_invalid_capture_times_are_not_silently_normalized(self):
        for fixture in (modern, legacy):
            for value in TIMES["invalid"]:
                with self.subTest(format=fixture.__name__, value=value), self.assertRaisesRegex(
                    CatalogError, "Дата сбора"
                ):
                    self.read({**fixture(), "captured_at": value})

    def test_conflicting_netbios_aliases_cannot_prove_short_name_registration(self):
        doc = modern()
        doc["netbios_name"] = "fixture"
        doc["inventory"]["netbios_name"] = "other"
        doc["dns_name"] = "fixture.example.test"
        for name in ("fixture", "other"):
            with self.subTest(registered=name), self.assertRaisesRegex(CatalogError, "Имя Windows"):
                self.read(doc, name)
        for name in (None, "fixture.example.test"):
            with self.subTest(registered=name):
                self.assertEqual(self.read(doc, name)["node_identity"]["netbios_name"], "FIXTURE")

    def test_equivalent_names_and_distinct_dns_aliases_are_allowed(self):
        for outer, inner in ((" alias ", "ALIAS"), ("alias", None), (None, "alias"), ("", "alias")):
            with self.subTest(outer=outer, inner=inner):
                doc = modern()
                doc.update(dns_name="fixture.example.test", netbios_name=outer)
                doc["inventory"]["netbios_name"] = inner
                report = self.read(doc, "fixture.example.test")
                self.assertEqual(report["node_identity"], {"dns_name": "fixture.example.test", "netbios_name": "ALIAS"})
