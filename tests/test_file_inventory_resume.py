import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock, patch

from auditledger import file_inventory, managed_collectors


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

    def test_current_path_replaces_earlier_component(self):
        prior = report("Previous", r"C:\Apps\same.exe")
        file_inventory.apply_pass(prior, {"next": cursor(), "resumed": False, "stamp": STAMP}, None, STAMP, now=NOW)
        current = report("Changed", r"c:\apps\same.exe")
        file_inventory.apply_pass(current, {"next": cursor(), "resumed": True, "stamp": STAMP}, prior, STAMP,
                                  now=NOW.replace(hour=23))
        self.assertEqual([row["name"] for row in current["software"]], ["Changed"])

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
