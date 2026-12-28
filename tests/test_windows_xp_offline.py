"""Keep the archived XP data contract aligned in both offline readers."""
from __future__ import annotations

import json
from pathlib import Path
from unittest import TestCase, mock

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from auditledger import folder_snapshots, snapshot_storage
from auditledger.model import canonical, sha256
from auditledger.sources.base import CatalogError


CASES = json.loads(
    (Path(__file__).resolve().parents[1] / "server/tests/fixtures/xp-offline-111.json").read_bytes()
)
BOM = b"\xef\xbb\xbf"


def encoded(doc):
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class SavedXpSnapshotTests(TestCase):
    def setUp(self):
        for name in ("describe_ports", "findings"):
            self.enterContext(mock.patch.object(folder_snapshots.windows_audit, name, return_value=[]))

    @staticmethod
    def parse(raw):
        return folder_snapshots.parse(raw, "192.0.2.13")

    def test_roundtrip_sp2_sp3(self):
        for sp in (2, 3):
            for original, normalized in CASES["timestamps"]:
                doc = dict(CASES["document"], service_pack=sp, captured_at=original)
                raw = encoded(doc)
                with self.subTest(pack=sp, captured_at=original):
                    plain = self.parse(raw)
                    self.assertEqual(self.parse(BOM + raw), plain)
                    self.assertEqual(plain["product"], "Windows XP")
                    self.assertEqual(plain["architecture"], "x86")
                    self.assertEqual(plain["service_pack"], sp)
                    self.assertEqual(plain["host"], doc["host"])
                    self.assertEqual(plain["facts_captured_at"], normalized)
                    self.assertEqual(plain["updates"], ["KB123456"])
                    self.assertEqual(plain["software"][0]["name"], "Учебный пример")
                    sections = plain["audit"]["sections"]
                    for key in ("servicing", "uac", "disk_protection", "secure_boot"):
                        self.assertEqual(sections[key]["status"], "not_applicable", key)
                    self.assertEqual(sections["defender"]["status"], "unavailable")
                    self.assertEqual(sections["services"]["status"], "unavailable")

    def test_saved_reports_reopen_offline_for_both_packs(self):
        # Only synthetic documents and an ephemeral in-memory key are used.
        key = AESGCM.generate_key(bit_length=256)
        with mock.patch.object(snapshot_storage, "load_key", return_value=key):
            for sp in (2, 3):
                with self.subTest(pack=sp):
                    stamp = CASES["timestamps"][-1][0]
                    doc = dict(CASES["document"], service_pack=sp, captured_at=stamp)
                    report = self.parse(encoded(doc))
                    before = canonical(report)
                    row = {
                        "project_id": "example",
                        "operation_id": f"fixture-{sp}",
                        "asset": report["host"],
                        "sha256": sha256(before),
                        "report": report,
                    }
                    saved = snapshot_storage.seal(row, key)
                    restored = snapshot_storage.open_snapshot(dict(row, report=saved))["report"]
                    self.assertEqual(canonical(restored), before)
                    self.assertEqual(restored["service_pack"], sp)
                    self.assertEqual(restored["facts_captured_at"], CASES["timestamps"][-1][1])

    def test_invalid_service_pack(self):
        for sp in CASES["invalid_packs"]:
            with self.subTest(pack=sp), self.assertRaises(CatalogError):
                self.parse(encoded(dict(CASES["document"], service_pack=sp)))
        missing = dict(CASES["document"])
        del missing["service_pack"]
        with self.assertRaises(CatalogError):
            self.parse(encoded(missing))

    def test_truncated_ambiguous_or_bad_dates(self):
        for sp in (2, 3):
            doc = dict(CASES["document"], service_pack=sp)
            raw = encoded(doc)
            dup = raw.replace(b'"service_pack":', br'"service_p\u0061ck":1,"service_pack":', 1)
            self.assertNotEqual(raw, dup)
            for payload in (dup, raw[:-1], BOM + BOM + raw):
                with self.subTest(pack=sp, payload=payload[:30]), self.assertRaises(CatalogError):
                    self.parse(payload)
            for stamp in CASES["invalid_dates"]:
                with self.subTest(pack=sp, stamp=stamp), self.assertRaises(CatalogError):
                    self.parse(encoded(dict(doc, captured_at=stamp)))
