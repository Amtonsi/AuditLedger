import time
import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from gzip import decompress
from pathlib import Path
from shutil import copyfile
from subprocess import run
from sys import platform
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from uuid import uuid4

from auditledger import export_signature, fleet_publish, folder_snapshots, managed_audit_report, node_sources
from auditledger import managed_inventory, snapshot_supplement
from auditledger.export_signature import CollectorKey
from auditledger.model import canonical, sha256
from auditledger.sources.base import CatalogError


class FolderTemporaryDirectory(TemporaryDirectory):
    def cleanup(self):
        for attempt in range(5):
            try:
                super().cleanup()
            except OSError as error:
                if getattr(error, "winerror", None) != 145 or attempt == 4:
                    raise
                time.sleep(0.1 * 2**attempt)
            else:
                return


class FolderSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.document = {
            "format": folder_snapshots.COLLECTOR,
            "platform": "windows",
            "sections": {},
            "inventory": {
                "platform": "windows", "os": "Microsoft Windows 10 Pro", "host": "CONTROL-10",
                "release": "10.0.19045", "build": "19045", "revision": 4000,
                "architecture": "64-bit", "role": "workstation", "product_type": 1,
            },
        }

    def parse(self, expected_hostname=None):
        return folder_snapshots.parse(canonical(self.document), "192.0.2.13", expected_hostname)

    def test_signed_gzip_snapshot_checks_signature_and_decoded_limit(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            private = root / "key.pem"
            key = export_signature.create_key(private, "Audit collector")
            group = node_sources.Collection(id="local", project_id=uuid4(), name="Lab",
                                            path=work, collector_keys=[key])
            supplied = root / "snapshot.json"
            supplied.write_bytes(canonical(self.document))
            published, = fleet_publish.publish(
                supplied, root, "windows", "windows-snapshot", address="192.0.2.13", signing_key=private,
                project=group.project_id, source_id=group.id, gzip_output=True,
            )
            self.assertTrue(published.name.endswith(".json.gz"))
            source = node_sources.match_export(group, published.name)
            self.assertLess(published.stat().st_size, supplied.stat().st_size)
            with self.assertRaises(CatalogError):
                node_sources.read_verified_export(source, supplied.stat().st_size - 1)
            payload, receipt = node_sources.read_verified_export(source, 4096)
            self.assertEqual(payload, supplied.read_bytes())
            self.assertEqual(receipt["encoding"], "gzip")
            self.assertEqual(receipt["file_bytes"], published.stat().st_size)
            self.assertEqual(receipt["payload_bytes"], len(payload))

            published.write_bytes(published.read_bytes() + b" ")
            with patch.object(node_sources, "unpack_snapshot") as unpack:
                with self.assertRaises(CatalogError):
                    node_sources.read_verified_export(source, 4096)
                unpack.assert_not_called()

    def test_rejects_invalid_capture_timestamps(self):
        for timestamp in (False, 0, "", [], {}, "2026-12-02T08:00:00"):
            with self.subTest(timestamp=timestamp):
                self.document["captured_at"] = timestamp
                with self.assertRaisesRegex(CatalogError, "Дата сбора"):
                    self.parse()

    def test_repeat_gzip_publication_replaces_the_signed_pair(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            key_path = root / "publisher.pem"
            key = export_signature.create_key(key_path, "Повторный сбор")
            inbox = root / "inbox"
            inbox.mkdir()
            group = node_sources.Collection(id="local", project_id=uuid4(), name="Lab",
                                            path=str(inbox), collector_keys=[key])
            source = root / "capture.json"
            started = datetime.now(timezone.utc) - timedelta(minutes=5)
            for elapsed in (0, 1):
                self.document["captured_at"] = (started + timedelta(minutes=elapsed)).isoformat()
                source.write_bytes(canonical(self.document))
                published, = fleet_publish.publish(
                    source, inbox, "windows", "windows-snapshot", address="192.0.2.13",
                    signing_key=key_path, project=group.project_id, source_id=group.id, gzip_output=True,
                )
            self.assertEqual(set(inbox.iterdir()), {published, export_signature.signature_path(published)})
            actual = node_sources.match_export(group, published.name)
            payload, proof = node_sources.read_verified_export(actual, folder_snapshots.MAX_BYTES)
            self.assertEqual(payload, canonical(self.document))
            self.assertEqual(proof["encoding"], "gzip")

    def test_keeps_capture_time_optional_and_preserves_timezone(self):
        self.assertNotIn("facts_captured_at", self.parse())
        self.document["captured_at"] = None
        self.assertNotIn("facts_captured_at", self.parse())
        self.document["captured_at"] = "2026-12-02T08:00:00+08:00"
        self.assertEqual(self.parse()["facts_captured_at"], "2026-12-02T08:00:00+08:00")

    def test_expected_dns_name_accepts_unicode_and_ascii_names_for_the_same_host(self):
        unicode_name = "рабочая-станция.example"
        ascii_name = unicode_name.encode("idna").decode("ascii")
        for collected, expected in ((ascii_name, unicode_name.upper() + "."), (unicode_name, ascii_name)):
            with self.subTest(collected=collected, expected=expected):
                self.document["dns_name"] = collected
                self.assertEqual(self.parse(expected)["node_identity"]["dns_name"], ascii_name)
        with self.assertRaisesRegex(CatalogError, "не соответствует источнику"):
            self.parse("рабочая-станция.other.example")

    def test_local_accounts_are_not_applicable_only_on_a_domain_controller(self):
        self.document["sections"]["local_accounts"] = {"status": "not_applicable"}
        self.assertEqual(self.parse()["audit"]["sections"]["local_accounts"], {"status": "unavailable"})
        self.document["inventory"].update(
            os="Microsoft Windows Server 2022", release="10.0.20348", build="20348",
            role="server", product_type=2,
        )
        self.assertEqual(self.parse()["audit"]["sections"]["local_accounts"], {"status": "not_applicable"})

    def test_folder_path_override_is_scoped_to_project_and_trusted_collection(self):
        project, another = uuid4(), uuid4()
        key = CollectorKey(name="test", public_key="0" * 64)
        groups = [
            node_sources.Collection(id="windows", project_id=identifier, name="Windows",
                                    path="/original", collector_keys=keys)
            for identifier, keys in ((project, [key]), (another, [key]), (uuid4(), []))
        ]
        db = Mock()
        db.execute.return_value.fetchall.return_value = [
            {"project_id": project, "collection_id": "windows", "path": "/new"},
            {"project_id": groups[2].project_id, "collection_id": "windows", "path": "/unexpected"},
        ]
        resolved = node_sources.apply_folder_paths(node_sources.Manifest(collections=groups), db)
        self.assertEqual([group.path for group in resolved.collections], ["/new", "/original", "/original"])
        self.assertEqual(resolved.collections[0].collector_keys, [key])

    def test_ui_folder_path_accepts_an_existing_directory_and_rejects_relative_paths(self):
        with TemporaryDirectory() as directory:
            self.assertEqual(node_sources.local_folder_path(directory), directory)
            with self.assertRaises(node_sources.SourceError):
                node_sources.local_folder_path("relative")
            with self.assertRaises(node_sources.SourceError):
                node_sources.local_folder_path(directory + "/missing")

    @unittest.skipUnless(platform == "win32", "requires Windows PowerShell")
    def test_agent_snapshot_is_compressed_in_memory_without_a_local_file(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "collect_windows_snapshot.ps1"
            copyfile(Path(__file__).resolve().parents[1] / "auditledger" / script.name, script)
            (root / "windows_inventory.ps1").write_text(
                "param([string]$FileRootsJson)\n"
                "@{host='CONTROL-10';platform='windows';os='Windows 10';"
                "release='10.0.19045';build='19045';role='workstation';architecture='64-bit'}",
                encoding="ascii",
            )
            for name in ("windows_host_audit.ps1", "windows_system_files.ps1", "windows_local_accounts.ps1"):
                (root / name).write_text("@{host='CONTROL-10'}", encoding="ascii")
            before = set(root.iterdir())
            collector = str(script).replace("'", "''")
            result = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                          f"$payload = & '{collector}' -InMemory; "
                          "[Console]::WriteLine([Convert]::ToBase64String($payload))"],
                         capture_output=True, check=True, timeout=15)
            from base64 import b64decode

            data = decompress(b64decode(result.stdout.splitlines()[-1]))
            self.assertEqual(folder_snapshots.parse(data, "192.0.2.13")["host"], "CONTROL-10")
            self.assertEqual(set(root.iterdir()), before)

    def test_verified_snapshot_only_fills_missing_sections_and_preserves_source_coverage(self):
        self.document["sections"] = {
            "password_policy": {"status": "partial", "value": {"source": "net accounts",
                                                              "values": {"MinimumPasswordLength": 0}}},
            "firewall": {"status": "collected", "value": {"profiles": [{"name": "Public", "enabled": True}]}},
            "tcp": {"status": "collected", "value": {"entries": [{"ip": "0.0.0.0", "port": 445, "pid": 42}]}},
        }
        self.document["captured_at"] = datetime.now(timezone.utc).isoformat()
        self.document["dns_name"] = "control-10.lab.test"
        with TemporaryDirectory() as work:
            root = Path(work)
            key_path = root / "collector.pem"
            key = export_signature.create_key(key_path, "Lab collector")
            group = node_sources.Collection(id="local", project_id=uuid4(), name="Lab", path=work, collector_keys=[key])
            supplied = root / "snapshot.json"
            incoming = self.document
            incoming["sections"]["hardware"] = {"status": "partial", "value": {"interfaces": [
                {"description": "Test adapter", "addresses": ["192.0.2.13"]}]}}
            supplied.write_bytes(canonical(incoming))
            with self.assertRaisesRegex(CatalogError, "Закреплённый IP"):
                fleet_publish.publish(supplied, root, "windows", "windows-snapshot", address="192.0.2.14",
                                      signing_key=key_path, project=group.project_id, source_id="local",
                                      expected_hostname="CONTROL-10")
            published, = fleet_publish.publish(supplied, root, "windows", "windows-snapshot", address="192.0.2.13",
                                               signing_key=key_path, project=group.project_id, source_id="local",
                                               expected_hostname="CONTROL-10")
            source = node_sources.match_export(group, published.name)

            def stored(export):
                raw, proof = node_sources.read_verified_export(export, folder_snapshots.MAX_BYTES)
                report = folder_snapshots.parse(raw, export.asset, export.expected_hostname)
                report["input_signature"] = proof
                return {"asset": export.asset, "report": report, "sha256": sha256(canonical(report))}

            saved = stored(source)
            outcome = {"asset": source.asset, "status": "partial"}
            network_report = self.parse()
            del network_report["facts_captured_at"]
            original_firewall = {"status": "partial", "value": {"profiles": [{"name": "Private", "enabled": True}]}}
            network_report["audit"]["sections"].update(password_policy={"status": "unavailable", "reason": "access_denied"},
                                                       firewall=original_firewall, tcp={"status": "unavailable"})
            network_report["audit"]["ports"] = []
            network_report["warnings"] = ["windows_audit_incomplete"]
            network_report["smb_file_search"] = {"status": "complete", "folders": []}
            network_report["collection"] = managed_inventory.inventory_receipt(network_report, "rpc")

            for changed, observed, offset, reason in (
                (False, "control-10.other.test", timedelta(), "identity"),
                (True, "control-10.lab.test", timedelta(), "identity"),
                (False, "control-10.lab.test", timedelta(hours=25), "time"),
            ):
                with self.subTest(reason=reason, observed=observed, changed=changed):
                    report = deepcopy(network_report)
                    if changed:
                        report["revision"] += 1
                    snapshot_supplement.fill(report, outcome.copy(), observed, [saved],
                                             now=datetime.now(timezone.utc) + offset)
                    self.assertEqual(report["collection"]["supplement"]["rejected"], {reason: 1})
                    self.assertEqual(report["audit"]["sections"]["password_policy"]["status"], "unavailable")

            second_folder = root / "second"
            second_folder.mkdir()
            second_group = group.model_copy(update={"id": "second", "path": str(second_folder)})
            conflicting = deepcopy(incoming)
            conflicting["sections"]["password_policy"]["value"]["values"]["MinimumPasswordLength"] = 12
            supplied.write_bytes(canonical(conflicting))
            conflicting_path, = fleet_publish.publish(
                supplied, second_folder, "windows", "windows-snapshot", address=source.asset,
                signing_key=key_path, project=group.project_id, source_id=second_group.id)
            conflicting_source = node_sources.match_export(second_group, conflicting_path.name)
            report = deepcopy(network_report)
            snapshot_supplement.fill(report, outcome.copy(), "control-10.lab.test", [saved, stored(conflicting_source)])
            self.assertEqual(report["collection"]["supplement"]["rejected"], {"conflict": 1})
            self.assertEqual(report["audit"]["sections"]["password_policy"]["status"], "unavailable")

            with patch("auditledger.windows_audit.reachability", side_effect=AssertionError("offline")):
                snapshot_supplement.fill(network_report, outcome, "control-10.lab.test", [saved])
            self.assertEqual(network_report["audit"]["sections"]["firewall"], original_firewall)
            self.assertEqual(network_report["audit"]["sections"]["password_policy"]["status"], "partial")
            self.assertEqual(network_report["audit"]["ports"][0]["reachability"], "unconfirmed")
            self.assertIn("Минимальная длина пароля равна нулю", [
                row["title"] for row in network_report["audit"]["findings"]])
            receipt = network_report["collection"]
            self.assertEqual(receipt["supplement"]["original"]["password_policy"], "unavailable")
            self.assertEqual(receipt["sections"]["password_policy"], "partial")
            summary = snapshot_supplement.coverage_rows(network_report, "rpc")
            self.assertTrue(any(row["adopted"] and row["observations"] == [
                "WMI/RPC · Недоступно", "Подписанный снимок · Собрано частично"] and "отказала" in row["note"]
                for row in summary))
            self.assertTrue(any(row["observations"] == ["SMB · Собрано"] for row in summary))
            snapshot = {"id": "fixture", "asset": source.asset, "transport": "rpc",
                        "hostname": "CONTROL-10", "identity": "Lab",
                        "captured_at": self.document["captured_at"], "report": network_report}
            self.assertIn("Покрытие аудита по источникам", managed_audit_report.render_html(snapshot))
            self.assertTrue(managed_audit_report.render(snapshot).startswith(b"%PDF-"))

            rejected = deepcopy(network_report)
            rejected["audit"]["sections"]["password_policy"] = {"status": "unavailable"}
            damaged = {**saved, "report": {**saved["report"], "input_signature": {}}}
            snapshot_supplement.fill(rejected, outcome.copy(), "control-10.lab.test", [damaged])
            self.assertEqual(rejected["collection"]["supplement"]["rejected"], {"invalid": 1})

    @unittest.skipUnless(platform == "win32", "requires Windows Script Host")
    def test_scheduled_collector_keeps_previous_snapshot_when_the_local_process_fails(self):
        with FolderTemporaryDirectory(prefix="scheduled collector ") as work:
            root = Path(work)
            directory = root / "output folder"
            directory.mkdir()
            schedule = root / "collect_windows_scheduled.cmd"
            copyfile(Path(__file__).resolve().parents[1] / "auditledger" / schedule.name, schedule)
            stub = root / "windows_legacy_inventory.js"
            stub.write_text(
                'var file = WScript.CreateObject("Scripting.FileSystemObject").CreateTextFile(WScript.Arguments.Item(3));\n'
                'file.Write("test evidence"); file.Close();\n', encoding="ascii")
            command = f'cmd.exe /d /s /c ""{schedule}" wsh "{directory}""'
            self.assertEqual(run(command, capture_output=True, timeout=15).returncode, 0)
            snapshot = directory / "snapshot.json"
            self.assertEqual(snapshot.read_text(encoding="ascii"), "test evidence")
            stub.write_text("WScript.Quit(7);\n", encoding="ascii")
            self.assertEqual(run(command, capture_output=True, timeout=15).returncode, 7)
            self.assertEqual(snapshot.read_text(encoding="ascii"), "test evidence")
            self.assertIn("Collector exit code: 7", (directory / "snapshot.log").read_text(encoding="ascii"))
