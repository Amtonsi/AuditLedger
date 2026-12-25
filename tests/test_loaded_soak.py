import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from scripts.acceptance import loaded_soak as soak


class LoadedSoakTests(unittest.TestCase):
    @staticmethod
    def completed():
        return {
            "elapsed_seconds": 1800, "samples": 181, "max_sample_gap": 10.03,
            "initial_running": 2, "seconds_with_overlap": 1800, "max_simultaneous": 2,
            "active_queue": {"min_simultaneous": 2},
            "idle_seconds": 0, "min_active": 2, "healthy_samples": 181, "completed": 10,
            "bad_operations": 0, "verified_reports": 10 * soak.SOURCES,
            "same_binary": True, "cleaned": True, "checks_per_source": 48, "first_result_checked": True,
            "memory": {
                name: {metric: {"growth": False} for metric in ("rss", "private", "handles")}
                for name in ("web", "worker", "scheduler", "postgres")
            },
        }

    def test_large_reports_keep_both_source_groups_and_their_signatures(self):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            soak.fixtures(root, "project", 48)
            sources = json.loads((root / "sources.json").read_bytes())["sources"]
            self.assertEqual(len({item["asset"] for item in sources}), 2 * soak.SOURCES)
            for source in (sources[0], sources[-1]):
                path = Path(source["path"])
                raw = path.read_bytes()
                self.assertEqual(len(json.loads(raw)["checks"]), 48)
                signature = json.loads(path.with_suffix(".json.sig.json").read_bytes())
                self.assertEqual(signature["metadata"]["digest"], hashlib.sha256(raw).hexdigest())
                public = bytes.fromhex(source["collector_keys"][0]["public_key"])
                Ed25519PublicKey.from_public_bytes(public).verify(
                    bytes.fromhex(signature["signature"]), soak.canonical(signature["metadata"])
                )

    def test_invalid_size_is_rejected_before_writing_a_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for count in (0, 23, 49, 256, 1000, 48.0):
                with self.subTest(count=count), self.assertRaises(ValueError):
                    soak.fixtures(root, "project", count)
            self.assertFalse(list(root.iterdir()))

    def test_completed_status_alone_cannot_pass_the_first_result_check(self):
        db = Mock()
        valid = {"received": 64, "stages": {"evaluated": 64, "failed": 0}}
        db.execute.return_value.fetchone.return_value = (valid,)
        soak.check_first_result(db)
        for row in (None, (None,), ({},), ({**valid, "received": 63},),
                    ({**valid, "stages": {"evaluated": 63, "failed": 1}},)):
            with self.subTest(row=row), self.assertRaises(RuntimeError):
                db.execute.return_value.fetchone.return_value = row
                soak.check_first_result(db)

    def test_counts_overlap_only_during_actual_execution(self):
        result = soak.overlap([(8, 11.25), (10.25, 12), (13, 17), (13.5, 15)], 10, 5)
        self.assertEqual(result["seconds_with_overlap"], 4)
        self.assertEqual(result["dual_busy_seconds"], 2.5)
        self.assertEqual(result["idle_seconds"], 1)

    def test_adjacent_intervals_have_no_overlap(self):
        result = soak.overlap([(0, 8), (8, 13), (13, 20)], 0, 20)
        self.assertEqual(result["dual_busy_seconds"], 0)
        self.assertEqual(result["seconds_with_overlap"], 0)
        self.assertEqual(result["idle_seconds"], 0)

    def test_queue_population_and_dispatch_gaps_are_separate(self):
        active = soak.overlap([(1, 8), (2, 5), (5, 10), (8, 9)], 3, 6)
        self.assertEqual((active["min_simultaneous"], active["max_simultaneous"]), (2, 2))
        running = soak.overlap([(1, 5), (2, 5), (5.02, 9), (5.03, 9)], 3, 6)
        self.assertEqual(running["longest_idle_seconds"], 0.02)
        self.assertEqual(running["min_simultaneous"], 0)
        data = dict(self.completed(), idle_seconds=0.02, active_queue=active)
        self.assertEqual(soak.gates(data), ["load_interrupted"])
        self.assertEqual(soak.gates(data, require_uninterrupted_execution=False), [])
        lost = soak.overlap([(1, 8), (2, 5), (5.001, 10), (8, 9)], 3, 6)
        data["active_queue"] = lost
        for strict in (False, True):
            self.assertIn("active_queue", soak.gates(data, require_uninterrupted_execution=strict))

    def test_rejects_short_interrupted_or_unverified_runs(self):
        self.assertEqual(soak.gates(self.completed()), [])
        for field, value, reason in (
            ("checks_per_source", 256, "workload"),
            ("first_result_checked", False, "workload"),
            ("max_sample_gap", 18, "sampling_gap"),
            ("elapsed_seconds", 1799.9, "duration"),
            ("samples", 180, "duration"),
            ("initial_running", 1, "concurrency"),
            ("seconds_with_overlap", 1799, "concurrency"),
            ("idle_seconds", 0.3, "load_interrupted"),
            ("min_active", 1, "active_queue"),
            ("active_queue", {"min_simultaneous": 1}, "active_queue"),
            ("max_simultaneous", 3, "worker_slots"),
            ("healthy_samples", 180, "readiness"),
            ("bad_operations", 1, "operations"),
            ("verified_reports", 0, "reports"),
            ("same_binary", False, "binary"),
            ("cleaned", False, "cleanup"),
            ("memory", {}, "memory"),
        ):
            with self.subTest(field=field):
                data = self.completed()
                data[field] = value
                self.assertIn(reason, soak.gates(data))

    def test_missing_metric_or_growth_is_not_a_pass(self):
        data = self.completed()
        del data["memory"]["web"]["private"]
        self.assertIn("memory", soak.gates(data))
        data = self.completed()
        data["memory"]["scheduler"]["handles"]["growth"] = True
        self.assertIn("memory", soak.gates(data))

    def test_trends_exclude_the_warmup_and_check_slope(self):
        samples = [
            {"seconds": t, "processes": {"web": {"private": t * 70000, "rss": 200,
                                                 "handles": 9999 if t < 300 else 10}}}
            for t in range(0, 601, 10)
        ]
        metrics = soak.trends(samples)["web"]
        self.assertTrue(metrics["private"]["growth"])
        self.assertFalse(metrics["rss"]["growth"])
        self.assertEqual(metrics["handles"]["peak"], 10)
        self.assertFalse(metrics["handles"]["growth"])
