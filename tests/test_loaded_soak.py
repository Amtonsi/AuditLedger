import contextlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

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

    def test_failure_diagnostics_keep_only_database_codes_and_event_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(soak.failure_diagnostics(root), {"sqlstate": {}, "events": {}})
            (root / "database.log").write_bytes(
                b"ALSOAK/57014/ERROR:  57014: statement timeout, private-value\n"
                b"ALSOAK/57014/STATEMENT:  SELECT 'SQL marker:  08006: private-value'\n"
                b"ALSOAK/57014/ERROR:  57014: another value\n"
                b"ALSOAK/55P03/\xff:  55P03: relation private-name\n"
                b"ALSOAK/55P03/DETAIL:  08006: ignore a mismatched marker\n"
                b"STATEMENT:  SELECT 'marker:  08006: private-value'\n"
                b"ALSOAK/00000/LOG:  00000: service\n"
            )
            (root / "services.log").write_bytes(
                b"Database error: DbError { personal: private-value }\n"
                b"postgresql://user:private-value@127.0.0.1/\n"
                b"thread 'scheduler' panicked at hidden-file:42\n"
            )
            self.assertEqual(soak.failure_diagnostics(root), {
                "sqlstate": {"57014": 2, "55P03": 1},
                "events": {"database_error": 1, "panic": 1},
            })

    def test_diagnostics_separate_measurement_from_disposable_stack_shutdown(self):
        for failure in (None, "startup", "measurement", "shutdown"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                log = root / "database.log"
                summary = {}

                @contextlib.contextmanager
                def fixture(*args):
                    if failure == "startup":
                        raise RuntimeError("startup")
                    log.write_bytes(b"ALSOAK/57014/ERROR:  57014: statement timeout, private\n")
                    try:
                        yield "running"
                    finally:
                        with log.open("ab") as stream:
                            stream.write(b"ALSOAK/08006/ERROR:  08006: disconnected\n" * 5)
                            stream.write(b"ALSOAK/57P01/FATAL:  57P01: shutdown\n")
                        if failure == "shutdown":
                            raise RuntimeError("shutdown")

                with patch.object(soak, "stack", fixture):
                    expected = self.assertRaisesRegex(RuntimeError, failure) if failure else contextlib.nullcontext()
                    with expected, soak.observed_stack(None, root, 48, summary) as value:
                        self.assertEqual(value, "running")
                        if failure == "measurement":
                            raise RuntimeError("measurement")
                self.assertEqual(summary.get("failure_phase"), failure)
                self.assertNotIn("private", json.dumps(summary))
                if failure == "startup":
                    self.assertNotIn("diagnostics_before_stop", summary)
                    self.assertEqual(summary["diagnostics_after_exit"]["sqlstate"], {})
                else:
                    self.assertEqual(summary["diagnostics_before_stop"]["sqlstate"], {"57014": 1})
                    self.assertEqual(summary["diagnostics_after_exit"]["sqlstate"],
                                     {"57014": 1, "08006": 5, "57P01": 1})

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

    def test_database_tree_observes_private_memory_and_skips_only_exited_children(self):
        import psutil
        db, child, gone = Mock(), Mock(), Mock()
        db.children.return_value = [child, gone]
        child.memory_info.return_value.private = 60
        child.num_handles.return_value = 5
        gone.memory_info.side_effect = psutil.NoSuchProcess(2)
        stats = soak.database_tree(db, {"private": 100, "rss": 200, "handles": 7})
        db.children.assert_called_once_with(recursive=True)
        self.assertEqual(stats, {"processes": 2, "exited": 1, "private": 160, "handles": 12})
        gone.memory_info.side_effect = psutil.AccessDenied(2)
        with self.assertRaises(psutil.AccessDenied):
            soak.database_tree(db, {"private": 100, "handles": 7})

    def test_tree_handles_separate_reused_pids_from_persistent_processes(self):
        # A backend exited and Windows recycled its PID before the next reading.
        before = {(12001, 1.0): 500, (12002, 2.0): 450}
        after = {(12001, 1.0): 505, (12002, 3.0): 490, (12003, 3.0): 481}
        counts = soak.handle_changes(before, after)
        self.assertEqual(counts, {
            "present_at_both": 1, "common_delta": 5,
            "first_only": 1, "first_only_handles": 450,
            "last_only": 2, "last_only_handles": 971, "total_delta": 526,
        })
        self.assertEqual(soak.handle_changes(after, after)["total_delta"], 0)
        reverse = soak.handle_changes(after, before)
        self.assertEqual(reverse["common_delta"], -5)
        self.assertEqual(reverse["total_delta"], -526)
        self.assertNotIn("1200", json.dumps(counts))

    def test_tree_endpoint_diagnostics_match_the_original_totals(self):
        import psutil

        root = Mock(pid=12001)
        root.create_time.return_value = 1.0
        child, gone = Mock(pid=12002), Mock(pid=12003)
        root.children.return_value = [child, gone]
        child.create_time.return_value = 2.0
        child.num_handles.return_value = 440
        child.memory_info.return_value.private = 245
        gone.memory_info.side_effect = psutil.NoSuchProcess(12003)
        members = {}
        totals = soak.database_tree(root, {"handles": 500, "private": 325}, members=members)
        self.assertEqual(totals, {"private": 570, "handles": 940, "processes": 2, "exited": 1})
        self.assertEqual(members, {(12001, 1.0): 500, (12002, 2.0): 440})
        self.assertEqual(sum(members.values()), totals["handles"])
        self.assertNotIn("1200", json.dumps(totals))

    def test_database_tree_required_when_selected_and_never_relaxes_other_gates(self):
        data = dict(self.completed(), track_postgres_tree=True)
        self.assertIn("postgres_tree", soak.gates(data))
        samples = [{"seconds": t, "postgres_tree": {
            "private": 100 if t >= 300 else 500000000, "handles": 7,
            "processes": 3, "exited": int(t == 300)}} for t in range(0, 1801, 10)]
        pilot = soak.tree_trends(samples[:4])
        self.assertEqual(pilot["samples"], 4)
        self.assertEqual(pilot["min_processes"], 3)
        self.assertNotIn("private", pilot)
        info = soak.tree_trends(samples)
        self.assertEqual(info["private"]["peak"], 100)
        self.assertEqual(info["exited"], 1)
        self.assertEqual(info["samples"], 181)
        self.assertEqual(info["min_processes"], 3)
        data["postgres_tree"] = info
        self.assertEqual(soak.gates(data), [])
        for bad in [dict(info, min_processes=1), dict(info, samples=180), dict(info, handles={}),
                    dict(info, private={"growth": True})]:
            data["postgres_tree"] = bad
            for strict in (False, True):
                self.assertIn("postgres_tree", soak.gates(data, require_uninterrupted_execution=strict))
        for sample in samples:
            sample["postgres_tree"]["private"] = sample["seconds"] * 66000
        data["postgres_tree"] = soak.tree_trends(samples)
        self.assertTrue(data["postgres_tree"]["private"]["growth"])
        self.assertIn("postgres_tree", soak.gates(data))
        data["postgres_tree"], data["idle_seconds"] = info, 0.03
        self.assertEqual(soak.gates(data), ["load_interrupted"])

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
