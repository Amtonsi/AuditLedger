"""Identity and chronology of stored, synthetic section supplements."""

from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from auditledger import snapshot_supplement as supplement
from auditledger.model import canonical, sha256


NOW = datetime(2026, 1, 2, 12, tzinfo=timezone.utc)
SAVED = "2026-01-02T11:00:00+00:00"
ASSET = "192.0.2.20"
DNS = "box.one.invalid"


def report(dns=DNS):
    sections = {name: {"status": "collected"} for name in supplement.windows_audit.SECTIONS}
    sections["services"] = {"status": "unavailable"}
    return {
        "host": "BOX", "node_identity": {"netbios_name": "BOX", "dns_name": dns},
        "role": "workstation", "build": 19045, "architecture": "x64", "release": "10.0.19045",
        "warnings": ["windows_audit_incomplete"], "audit": {"sections": sections},
        "collection": {"sections": {key: row["status"] for key, row in sections.items()}},
    }


def stored(captured=SAVED, *, dns=DNS, signed=NOW.isoformat(), marker="a", status="collected"):
    saved = report(dns)
    saved["facts_captured_at"] = captured
    saved["input_signature"] = {"signed_at": signed, "sha256": marker * 64}
    saved["audit"]["sections"]["services"] = {"status": status, "value": {"entries": []}}
    return {"asset": ASSET, "report": saved, "sha256": sha256(canonical(saved))}


class SnapshotSupplementIdentityTests(unittest.TestCase):
    def apply(self, *sources, observed="BOX", live=None):
        live = live or report()
        outcome = {"asset": ASSET, "status": "partial"}
        with patch.object(supplement.snapshot_storage, "encryption_required", return_value=False), \
                patch.object(supplement.windows_audit, "findings", return_value=[]):
            supplement.fill(live, outcome, observed, sources, now=NOW)
        receipt = live["collection"]["supplement"]
        return receipt, outcome["status"]

    def test_short_name_must_not_hide_different_full_domains(self):
        for observed, dns in (("BOX", "box.two.invalid"), ("box.two.invalid", ""), ("OTHER_BOX", DNS)):
            with self.subTest(observed=observed, dns=dns):
                receipt, status = self.apply(stored(dns=dns), observed=observed)
                self.assertEqual(receipt["rejected"], {"identity": 1})
                self.assertEqual(status, "partial")

    def test_matching_dns_and_legacy_short_name_allow_supplement(self):
        for dns in ("BOX.ONE.INVALID.", ""):
            with self.subTest(dns=dns):
                receipt, status = self.apply(stored(dns=dns))
                self.assertEqual(receipt["adopted"], ["services"])
                self.assertEqual(status, "complete")

    def test_saved_host_cannot_contradict_its_identity_or_live_netbios_name(self):
        for field in ("host", "netbios_name"):
            with self.subTest(field=field):
                source = stored()
                saved = source["report"]
                target = saved if field == "host" else saved["node_identity"]
                target[field] = "OTHER"
                source["sha256"] = sha256(canonical(saved))
                receipt, status = self.apply(source)
                self.assertEqual(receipt["rejected"], {"identity": 1})
                self.assertEqual(status, "partial")

    def test_unavailable_build_keeps_incomplete_warning(self):
        for field, state in (("build", "unavailable"), ("build", "partial"), ("extra", "partial")):
            with self.subTest(field=field, state=state):
                live = report()
                live["audit"]["sections"][field] = {"status": state}
                live["collection"]["sections"][field] = state
                receipt, status = self.apply(stored(), live=live)
                self.assertEqual(receipt["adopted"], ["services"])
                self.assertIn("windows_audit_incomplete", live["warnings"])
                self.assertEqual(status, "partial")

    def test_partial_data_cannot_be_promoted_when_the_original_warning_was_missing(self):
        live = report()
        live["warnings"] = []
        receipt, status = self.apply(stored(status="partial"), live=live)
        self.assertEqual(receipt["adopted"], ["services"])
        self.assertEqual(live["warnings"], ["windows_audit_incomplete"])
        self.assertEqual(status, "partial")

    def test_distinct_ticks_choose_newest_in_either_order_and_preserve_timestamp(self):
        newest = "2026-01-02T12:00:00.000000200+01:00"
        sources = [stored("2026-01-02T11:00:00.0000001Z"), stored(newest, marker="b")]
        for order in (sources, sources[::-1]):
            receipt, status = self.apply(*order)
            self.assertEqual(receipt["rejected"], {})
            self.assertEqual(receipt["captured_at"], newest)
            self.assertEqual(status, "complete")

    def test_equal_instants_with_different_payloads_still_conflict(self):
        receipt, status = self.apply(stored("2026-01-02T11:00:00.0000001Z"),
                                     stored("2026-01-02T12:00:00.000000100+01:00", marker="b"))
        self.assertEqual(receipt["rejected"], {"conflict": 1})
        self.assertEqual(status, "partial")

    def test_newer_valid_instant_takes_priority_over_older_conflict_and_invalid_future(self):
        newest = "2026-01-02t11:00:00.0000000001z"
        sources = [stored(), stored(marker="b"), stored(newest, marker="c", status="partial"),
                   stored("2026-01-02T12:00:00.0000000001Z", marker="d")]
        for order in (sources, sources[::-1]):
            receipt, status = self.apply(*order)
            self.assertEqual(receipt["captured_at"], newest)
            self.assertEqual(receipt["rejected"], {"time": 1})
            self.assertEqual(status, "partial")

    def test_exact_age_and_signature_limits_are_inclusive(self):
        for stamp in ("2026-01-01T13:00:00.0000000+01:00", "2026-01-02T12:00:00.0000000Z"):
            with self.subTest(stamp=stamp):
                receipt, status = self.apply(stored(stamp, signed=stamp))
                self.assertEqual(receipt["captured_at"], stamp)
                self.assertEqual(status, "complete")

    def test_future_unsigned_or_naive_times_are_not_adopted(self):
        for captured, signed in (("2026-01-02T12:00:00.0000001Z", "2026-01-02T12:00:01Z"),
                                 ("2026-01-02T11:00:00.0000001Z", SAVED),
                                 ("2026-01-02T11:00:00", NOW.isoformat()),
                                 (SAVED, "2026-01-02T11:30:00")):
            with self.subTest(captured=captured, signed=signed):
                receipt, status = self.apply(stored(captured, signed=signed))
                self.assertEqual(receipt["rejected"], {"time": 1})
                self.assertEqual(status, "partial")
