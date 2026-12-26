import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock, patch

from auditledger import file_inventory, managed_collectors, managed_inventory


STAMP = "a" * 64
NOW = datetime(2026, 11, 30, 22, tzinfo=timezone.utc)


def cursor(after="Apps"):
    return {"version": 1, "stamp": STAMP, "root": 0,
            "frames": [{"path": "C:\\", "after": after}, {"path": "C:\\Apps", "after": "index.exe"}]}


def report(name, path):
    return {"software_coverage": {"files": {"status": "partial", "limited": True, "all_local_disks": True,
                                            "files_seen": 5, "records": 1}},
            "software": [{"kind": "file", "name": name, "version": "1", "vendor": "Vendor",
                          "evidence": [{"source": "files", "reference": path}]}]}


def resume_with_previous(count):
    prior = report("Synthetic", r"C:\Apps\old-00000.exe")
    prior["software"][0]["evidence"] = [
        {"source": "files", "reference": rf"C:\Apps\old-{index:05}.exe"}
        for index in range(count)
    ]
    file_inventory.apply_pass(
        prior, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
    current = report("Synthetic", r"C:\Apps\new.exe")
    current["software_coverage"]["files"].update(status="complete", limited=False)
    file_inventory.apply_pass(
        current, {"next": None, "resumed": True, "stamp": STAMP}, prior, STAMP,
        now=NOW.replace(hour=23))
    return current


def evidence_references(report_value):
    return {item["reference"] for row in report_value["software"] if row["kind"] == "file"
            for item in row["evidence"]}


class FileInventoryResumeTests(unittest.TestCase):
    def test_cursor_has_one_local_chain(self):
        self.assertEqual(file_inventory.validated_cursor(cursor()), cursor())
        for bad in (cursor(".."), cursor("Other"), {**cursor(), "root": 26},
                    {**cursor(), "frames": [{"path": "\\\\server\\share", "after": ""}]}):
            with self.subTest(bad=bad):
                self.assertIsNone(file_inventory.validated_cursor(bad))

    def test_followup_keeps_observation_times_and_counts(self):
        prior = report("Previous", r"C:\Apps\old.exe")
        file_inventory.apply_pass(prior, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
        current = report("Current", r"C:\Apps\new.exe")
        current["software_coverage"]["files"].update(status="complete", limited=False)
        then = NOW.replace(hour=23)
        file_inventory.apply_pass(current, {"next": None, "resumed": True, "stamp": STAMP}, prior, STAMP, now=then)
        files = current["software_coverage"]["files"]
        self.assertEqual((files["passes"], files["files_seen"], files["records"], files["status"]),
                         (2, 10, 2, "complete"))
        current_file, old_file = (row["evidence"][0] for row in current["software"])
        self.assertEqual(current_file["observed_at"], then.isoformat())
        self.assertEqual(old_file["observed_at"], NOW.isoformat())
        self.assertTrue(old_file["previous_pass"])
        self.assertFalse(files["continuation_pending"])

    def test_per_pass_batch_is_not_permanent_evidence_limit(self):
        prior = report("Previous", r"C:\Apps\old.exe")
        file_inventory.apply_pass(prior, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
        current = report("Current", r"C:\Apps\new.exe")
        current["software_coverage"]["files"].update(status="complete", limited=False)
        file_inventory.apply_pass(current, {"next": None, "resumed": True, "stamp": STAMP}, prior, STAMP,
                                  now=NOW.replace(hour=23))
        files = current["software_coverage"]["files"]
        self.assertEqual(files["records"], 2)
        self.assertFalse(files["continuation_pending"])
        self.assertFalse(files["limited"])
        self.assertFalse(files.get("records_limited", False))
        self.assertEqual(files["status"], "complete")

    def test_evidence_above_legacy_cap_remains_complete(self):
        current = resume_with_previous(12_000)
        files = current["software_coverage"]["files"]
        self.assertEqual((files["records"], files["status"]), (12_001, "complete"))
        self.assertFalse(files["limited"])
        self.assertFalse(files.get("records_limited", False))
        expected = {r"C:\Apps\new.exe"}
        expected.update(rf"C:\Apps\old-{index:05}.exe" for index in range(12_000))
        self.assertEqual(evidence_references(current), expected)
        self.assertEqual(len(evidence_references(current)), 12_001)

    def test_evidence_cap_remains_fail_closed_without_duplicates(self):
        current = resume_with_previous(32_768)
        files = current["software_coverage"]["files"]
        self.assertEqual((files["records"], files["status"]), (32_768, "partial"))
        self.assertTrue(files["limited"])
        self.assertTrue(files["records_limited"])
        expected = {r"C:\Apps\new.exe"}
        expected.update(rf"C:\Apps\old-{index:05}.exe" for index in range(32_767))
        self.assertEqual(evidence_references(current), expected)
        self.assertEqual(len(evidence_references(current)), 32_768)
        self.assertNotIn(r"C:\Apps\old-32767.exe", evidence_references(current))

    def test_actual_evidence_limit_remains_visible(self):
        prior = report("Previous", r"C:\Apps\old.exe")
        prior["software_coverage"]["files"]["records_limited"] = True
        file_inventory.apply_pass(prior, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
        current = report("Current", r"C:\Apps\new.exe")
        current["software_coverage"]["files"].update(status="complete", limited=False)
        file_inventory.apply_pass(current, {"next": None, "resumed": True, "stamp": STAMP}, prior, STAMP,
                                  now=NOW.replace(hour=23))
        files = current["software_coverage"]["files"]
        self.assertTrue(files["records_limited"])
        self.assertTrue(files["limited"])
        self.assertEqual(files["status"], "partial")

    def test_current_path_replaces_earlier_component(self):
        prior = report("Previous", r"C:\Apps\same.exe")
        file_inventory.apply_pass(prior, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
        current = report("Changed", r"c:\apps\same.exe")
        file_inventory.apply_pass(current, {"next": cursor(), "resumed": True, "stamp": STAMP}, prior, STAMP,
                                  now=NOW.replace(hour=23))
        self.assertEqual([row["name"] for row in current["software"]], ["Changed"])

    def test_distinct_metadata_at_the_same_path_survives_until_that_path_is_revisited(self):
        prior = report("Example", r"C:\Apps\old.exe")
        first = prior["software"][0]
        fact = dict(first["evidence"][0], file_version="4.2 Build 3", product_version="4.2")
        first["evidence"] = [fact, dict(fact, file_version="4.2 Build 4"), dict(fact, reference=r"c:\apps\OLD.exe")]
        prior["software"].append(dict(first, version="2", evidence=[dict(fact)]))
        file_inventory.apply_pass(prior, {"next": cursor(), "stamp": STAMP}, None, STAMP, now=NOW)
        first["evidence"][2].update(observed_at="2026-11-30T21:00:00+00:00", previous_pass=True)
        current = report("Example", r"C:\Apps\new.exe")
        file_inventory.apply_pass(current, {"next": cursor(), "resumed": True, "stamp": STAMP},
                                  prior, STAMP, now=NOW + timedelta(minutes=5))
        self.assertEqual(current["software_coverage"]["files"]["records"], 4)
        previous = [(row["version"], item) for row in current["software"] for item in row["evidence"]
                    if item.get("previous_pass")]
        self.assertEqual([(version, item["file_version"]) for version, item in previous],
                         [("1", "4.2 Build 3"), ("1", "4.2 Build 4"), ("2", "4.2 Build 3")])
        self.assertTrue(all(item["observed_at"] == NOW.isoformat() for _, item in previous))
        self.assertTrue(all(item["product_version"] == "4.2" for _, item in previous))
        replacement = report("Changed", r"c:\apps\OLD.exe")
        file_inventory.apply_pass(replacement, {"next": None, "resumed": True, "stamp": STAMP},
                                  current, STAMP, now=NOW + timedelta(minutes=10))
        self.assertEqual(replacement["software_coverage"]["files"]["records"], 2)
        self.assertEqual(evidence_references(replacement), {r"c:\apps\OLD.exe", r"C:\Apps\new.exe"})

    @patch.object(file_inventory, "MAX_FILE_EVIDENCE", 3)
    def test_limit_counts_distinct_evidence_even_when_paths_repeat(self):
        for overflow in (False, True):
            prior = report("Old", r"C:\Apps\old.exe")
            old = prior["software"][0]["evidence"]
            old.append(dict(old[0]))
            if overflow:
                old.append(dict(old[0], product_version="2"))
            current = report("New", r"C:\Apps\new.exe")
            new = current["software"][0]["evidence"]
            new.append(dict(new[0], file_version="1"))
            with self.subTest(overflow=overflow):
                limited = file_inventory.keep_previous_files(current["software"], prior, NOW.isoformat())
                self.assertEqual(limited, overflow)
                self.assertEqual(sum(len(row["evidence"]) for row in current["software"]), 3)

    def test_denials_survive_resume_without_becoming_a_collection_limit(self):
        prior = report("Previous", r"C:\Apps\old.exe")
        prior["software_coverage"]["files"].update(errors=1, access_denied=1)
        file_inventory.apply_pass(prior, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
        current = report("Current", r"C:\Apps\new.exe")
        current["software_coverage"]["files"].update(status="complete", limited=False)
        file_inventory.apply_pass(current, {"next": None, "resumed": True, "stamp": STAMP}, prior, STAMP, now=NOW)
        files = current["software_coverage"]["files"]
        self.assertEqual((files["status"], files["errors"], files["access_denied"]), ("partial", 1, 1))
        self.assertFalse(files["limited"])
        self.assertFalse(files["continuation_pending"])

    def test_windows_coverage_accepts_only_structured_walk_failures(self):
        valid = [
            {"operation": "read_dir", "path": r"C:\Denied", "raw_os_error": 5},
            {"operation": "depth_limit", "path": r"C:\Deep", "raw_os_error": None},
        ]
        files = managed_inventory.windows_coverage({"files": {
            "status": "partial", "errors": 7, "access_denied": 1, "failures": valid,
            "failures_dropped": 3, "roots": ["C:\\"],
        }})["files"]
        self.assertEqual(files["failures"], valid)
        self.assertEqual(files["failures_dropped"], 3)
        self.assertEqual((files["errors"], files["access_denied"]), (7, 1))

        invalid = [
            {"operation": "format_debug", "path": r"C:\Denied", "raw_os_error": 5},
            {"operation": "read_dir", "path": "relative\\file.exe", "raw_os_error": 5},
            {"operation": "read_dir", "path": r"C:\Denied", "raw_os_error": 5, "message": "secret"},
            {"operation": "read_dir", "path": r"C:\Denied", "raw_os_error": "5"},
            {"operation": "read_dir", "path": r"C:\Denied", "raw_os_error": 5.0},
            {"operation": "read_dir", "path": r"C:\Denied", "raw_os_error": 5, "Debug": "secret"},
        ]
        for failure in invalid:
            with self.subTest(failure=failure):
                files = managed_inventory.windows_coverage({"files": {
                    "status": "partial", "errors": 1, "failures": [failure],
                }})["files"]
                self.assertEqual(files["failures"], [])
                self.assertEqual(files["errors"], 1)

    def test_windows_coverage_caps_each_failure_pass(self):
        failures = [{"operation": "entry_metadata", "path": rf"C:\file-{index}.exe",
                     "raw_os_error": 5} for index in range(70)]
        files = managed_inventory.windows_coverage({"files": {
            "status": "partial", "errors": 72, "failures": failures, "failures_dropped": 2,
        }})["files"]
        self.assertEqual(files["failures"], failures[:64])
        self.assertEqual(files["failures_dropped"], 8)
        self.assertEqual(files["errors"], 72)

    def test_walk_diagnostics_and_metrics_merge_across_passes(self):
        prior = report("Previous", r"C:\Apps\old.exe")
        prior["software_coverage"]["files"].update(
            errors=1, access_denied=1, failures_dropped=1,
            failures=[{"operation": "read_dir", "path": r"C:\Old", "raw_os_error": 5}],
        )
        file_inventory.apply_pass(prior, {
            "next": cursor(), "resumed": False, "stamp": STAMP,
            "stop_reason": "directory_batch", "directory_batches": 2,
            "directory_entries_scanned": 4096, "elapsed_ms": 100,
            "limits": {"directory_entries": 4096, "records": 512}, "pass_in_run": 1,
        }, None, STAMP, now=NOW)
        current = report("Current", r"C:\Apps\new.exe")
        current["software_coverage"]["files"].update(
            status="complete", limited=False, errors=2, failures_dropped=2,
            failures=[{"operation": "entry_metadata", "path": r"C:\New\app.exe", "raw_os_error": 5}],
        )
        file_inventory.apply_pass(current, {
            "next": None, "resumed": True, "stamp": STAMP,
            "stop_reason": "deadline", "directory_batches": 3,
            "directory_entries_scanned": 5000, "elapsed_ms": 150,
            "limits": {"directory_entries": 2048, "records": 256}, "pass_in_run": 2,
        }, prior, STAMP, now=NOW.replace(hour=23))
        files = current["software_coverage"]["files"]
        self.assertEqual([row["path"] for row in files["failures"]], [r"C:\Old", r"C:\New\app.exe"])
        self.assertEqual((files["errors"], files["access_denied"], files["failures_dropped"]), (3, 1, 3))
        self.assertEqual(files["stop_reason"], "deadline")
        self.assertEqual(files["stop_reasons"], {"directory_batch": 1, "deadline": 1})
        self.assertEqual((files["directory_batches"], files["directory_entries_scanned"], files["elapsed_ms"]),
                         (5, 9096, 250))
        self.assertEqual((files["effective_directory_entries"], files["effective_records"], files["pass_in_run"]),
                         (2048, 256, 2))

    def test_walk_failure_history_is_capped_at_4096(self):
        previous_failures = [{"operation": "read_dir", "path": rf"C:\old-{index}.exe",
                              "raw_os_error": 5} for index in range(4090)]
        prior = report("Previous", r"C:\Apps\old.exe")
        prior["software_coverage"]["files"].update(errors=7, failures=previous_failures, failures_dropped=3)
        file_inventory.apply_pass(prior, {"next": cursor(), "resumed": False, "stamp": STAMP},
                                  None, STAMP, now=NOW)
        current_failures = [{"operation": "entry_metadata", "path": rf"C:\new-{index}.exe",
                             "raw_os_error": 5} for index in range(20)]
        current = report("Current", r"C:\Apps\new.exe")
        current["software_coverage"]["files"].update(errors=11, failures=current_failures, failures_dropped=5)
        file_inventory.apply_pass(current, {"next": None, "resumed": True, "stamp": STAMP},
                                  prior, STAMP, now=NOW.replace(hour=23))
        files = current["software_coverage"]["files"]
        self.assertEqual(len(files["failures"]), 4096)
        self.assertEqual(files["failures"][:4090], previous_failures)
        self.assertEqual(files["failures"][-6:], current_failures[:6])
        self.assertEqual(files["failures_dropped"], 22)
        self.assertEqual(files["errors"], 18)

    def test_old_agent_without_walk_diagnostics_is_accepted(self):
        files = managed_inventory.windows_coverage({"files": {
            "status": "complete", "all_local_disks": True, "errors": 0,
        }})["files"]
        self.assertNotIn("failures", files)
        self.assertNotIn("failures_dropped", files)
        current = report("Current", r"C:\Apps\new.exe")
        file_inventory.apply_pass(current, {"next": None, "resumed": False, "stamp": STAMP},
                                  None, STAMP, now=NOW)
        self.assertNotIn("stop_reasons", current["software_coverage"]["files"])
        self.assertNotIn("directory_batches", current["software_coverage"]["files"])

    def test_cursor_uses_utf16_units_for_cyrillic_paths(self):
        name = "я" * 191
        value = {"version": 1, "stamp": STAMP, "root": 0,
                 "frames": [{"path": "C:\\", "after": name}, {"path": "C:\\" + name, "after": ""}]}
        self.assertEqual(file_inventory.validated_cursor(value), value)
        too_many_units = "C:\\" + "\\".join(("😀" * 120, "😀" * 120))
        self.assertFalse(file_inventory.local_path(too_many_units))

    def test_cursor_is_sent_on_inventory_probe_only(self):
        profile = SimpleNamespace(file_roots=[])
        options = managed_collectors.windows_probe(profile, file_walk=cursor())
        self.assertEqual(json.loads(options["file_roots_json"])["file_walk"], cursor())
        custom = managed_collectors.windows_probe(profile, "Write-Output 'x'", file_walk=cursor())
        self.assertNotIn("file_walk", json.loads(custom["file_roots_json"]))

    def test_previous_pass_is_limited_to_the_same_task_scope_and_seven_days(self):
        operation = {"project_id": "project", "task_id": "task", "id": "run"}
        target = {"asset": "192.0.2.9", "hostname": "workstation.example.test"}
        database = Mock()
        saved = report("Previous", r"C:\Apps\old.exe")
        file_inventory.apply_pass(saved, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
        with patch.object(file_inventory.snapshot_storage, "open_snapshot", return_value={"report": saved}):
            self.assertIs(file_inventory.previous_pass(database, operation, target, STAMP, now=NOW), saved)
            self.assertIsNone(file_inventory.previous_pass(database, operation, target, "other", now=NOW))
            self.assertIsNone(file_inventory.previous_pass(database, operation, target, STAMP,
                                                           now=NOW + timedelta(days=8)))
        self.assertEqual(database.execute.call_args.args[1][:4],
                         (operation["project_id"], target["asset"], target["hostname"], operation["task_id"]))
        self.assertIn("s.transport IN ('ssh', 'winrm', 'winrm-http')", database.execute.call_args.args[0])

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell fixture")
    def test_powershell_walk_resumes_inside_a_folder(self):
        fixture = r"""
$ErrorActionPreference = 'Stop'
$roots = @($env:AUDIT_TEST_RESUME_TREE)
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($env:AUDIT_TEST_RESUME_SCRIPT, [ref]$tokens, [ref]$errors)
if ($errors) { throw ($errors | Out-String) }
$walk = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $n.Name -eq 'Invoke-InventoryFileWalk'}, $true)
. ([ScriptBlock]::Create($walk.Extent.Text))
function Get-LocalInventoryItem($Path) { Get-Item -LiteralPath $Path }
function Get-InventoryFileEvidence($Item, $Seen) { $Item.Name }
$first = [Collections.Generic.List[string]]::new()
$state = @{files_seen=0;directories_seen=0;binaries_seen=0;reparse_skipped=0;errors=0;limited=$false}
$progress = @{}
Invoke-InventoryFileWalk $roots @{} stamp $state $progress 60 | ForEach-Object {
    if ($first.Count -eq 1) { $state.limited = $true } else { $first.Add($_) }
}
$next = $progress.next | ConvertTo-Json -Depth 5 | ConvertFrom-Json
$remaining = @(Invoke-InventoryFileWalk $roots $next stamp @{files_seen=0;directories_seen=0;binaries_seen=0;
    reparse_skipped=0;errors=0;limited=$false} $progress 60)
$resumed = $progress.resumed
$restart = @(Invoke-InventoryFileWalk $roots $next new-stamp @{files_seen=0;directories_seen=0;binaries_seen=0;
    reparse_skipped=0;errors=0;limited=$false} $progress 60)
@{first=@($first | ForEach-Object {$_}); remaining=$remaining; restart=$restart;
  resumed=$resumed; restarted=(-not $progress.resumed)} | ConvertTo-Json -Depth 6 -Compress
"""
        with TemporaryDirectory() as folder:
            root = Path(folder)
            child = root / "app"
            child.mkdir()
            for path in (child / "a.exe", child / "b.exe", root / "end.exe"):
                path.touch()
            result = subprocess.run([managed_collectors.powershell(), "-NoProfile", "-NonInteractive",
                                     "-EncodedCommand", managed_collectors.encoded(fixture)],
                                    env={**os.environ, "AUDIT_TEST_RESUME_TREE": folder,
                                         "AUDIT_TEST_RESUME_SCRIPT": str(Path(managed_collectors.__file__)
                                                                         .with_name("windows_inventory.ps1"))},
                                    check=True, capture_output=True, timeout=20)
        output = json.loads(result.stdout)
        self.assertTrue(output["resumed"])
        self.assertTrue(output["restarted"])
        self.assertEqual(output["first"], ["a.exe"])
        self.assertEqual(output["remaining"], ["b.exe", "end.exe"])
        self.assertEqual(output["restart"], ["a.exe", "b.exe", "end.exe"])
