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

    def legacy_sections(self, *, services=None, accounts=None):
        self.document = {
            "format": "auditledger-windows-legacy/1", "platform": "windows", "host": "test-xp",
            "role": "workstation", "architecture": "x86", "os": "Windows XP Professional",
            "release": "5.1.2600", "build": "2600", "service_pack": 3, "software": [], "updates": [],
            "services": services or [], "local_accounts": accounts or [],
            "coverage": {"registry32": "collected", "updates": "collected",
                         "services": "partial", "local_accounts": "partial"},
        }
        return self.parse()["audit"]["sections"]

    def test_legacy_service_preserves_observations_without_inventing_a_pid(self):
        service = {"name": "sample", "display_name": "Пример", "state": "Stopped", "start_mode": "Auto",
                   "pid": 0, "identity": "Служба", "binary": r"C:\Пример\служба.exe"}
        invalid = (None, False, True, -1, 2**32, 1.0, "0")
        services = [service, {**service, "pid": 2**32 - 1}] + [
            {**service, "pid": pid, "binary": [], "identity": 7} for pid in invalid]
        section = self.legacy_sections(services=services)["services"]
        self.assertEqual(section["status"], "partial")
        rows = section["value"]["entries"]
        self.assertEqual(len(rows), len(services))
        self.assertEqual(rows[0], {"name": "sample", "display": "Пример", "state": "Stopped",
                                   "startup": "Auto", "pid": 0, "identity": "Служба", "binary": service["binary"]})
        self.assertIs(type(rows[0]["pid"]), int)
        self.assertEqual(rows[1]["pid"], 2**32 - 1)
        for row in rows[2:]:
            self.assertIsNone(row["pid"])
            self.assertIsNone(row["binary"])
            self.assertIsNone(row["identity"])

    def test_legacy_account_flags_and_rid_require_typed_evidence(self):
        base = {"name": "Пример", "sid": "S-1-5-21-1-2-3-501", "disabled": False, "locked": False,
                "password_required": True, "password_expires": False, "password_expires_flag": True,
                "builtin_rid": 500}
        maximum = 2**32 - 1
        invalid = (None, 501, "s-1-5-21-1-2-3-501", "S-1-5-21-1-2-501", "S-1-5-21-1-2-3-4-501",
                   "S-1-5-21-1-2-3-501\n", " S-1-5-21-1-2-3-501", "S-1-5-21-1-2-3-+501",
                   "S-1-5-21-1-2-3-٥٠١", "S-1-5-21-1-2-3-00000000501",
                   "S-1-5-21-4294967296-2-3-501", "S-1-5-21-1-2-3-4294967296")
        accounts = [base, {**base, "sid": "S-1-5-21-0-0-0-0", "password_expires": None},
                    {"name": "Другой", "sid": f"S-1-5-21-{maximum}-2-3-{maximum}",
                     "password_expires_flag": False}] + [
            {**base, "sid": sid, "password_expires": 1, "password_expires_flag": 0,
             "locked": 0, "password_required": "false"} for sid in invalid]
        section = self.legacy_sections(accounts=accounts)["local_accounts"]
        self.assertEqual(section["status"], "partial")
        rows = section["value"]["accounts"]
        self.assertEqual(len(rows), len(accounts))
        self.assertIs(type(rows[1]["builtin_rid"]), int)
        self.assertEqual([r["builtin_rid"] for r in rows[:3]], [501, 0, maximum])
        self.assertIs(rows[0]["enabled"], True)
        self.assertIs(rows[0]["locked"], False)
        self.assertIs(rows[0]["password_required"], True)
        self.assertIs(rows[0]["password_expires_flag"], False)
        self.assertIs(rows[1]["password_expires_flag"], True)
        self.assertIs(rows[2]["password_expires_flag"], False)
        for row in rows[3:]:
            for key in ("builtin_rid", "password_expires_flag", "locked", "password_required"):
                self.assertIsNone(row[key])

    def test_process_paths_and_pid_coverage_are_recalculated_for_saved_inventory(self):
        def processes(value, status="collected"):
            self.document["sections"]["processes"] = {"status": status, "value": value}
            return self.parse()["audit"]["sections"]["processes"]

        rows = [{"pid": 0}, {"pid": 4, "path": None}, {"pid": 100, "path": "  ", "path_status": "collected"},
                {"pid": 101, "path": "service.exe", "path_status": "unavailable"}]
        result = processes({"total": 4, "entries": rows, "missing_executable_path": [101]})
        self.assertEqual(result["status"], "partial")
        value = result["value"]
        self.assertEqual(value["enumeration"], "complete")
        self.assertEqual(value["executable_path_not_applicable"], [0, 4])
        self.assertEqual(value["missing_executable_path"], [100])
        self.assertEqual([r["path_status"] for r in value["entries"]],
                         ["not_applicable", "not_applicable", "unavailable", "collected"])
        self.assertEqual(processes(value), result)
        self.assertEqual(processes({"total": 2, "entries": rows[:2]}, "partial")["status"], "collected")
        self.assertEqual(processes(value, "unavailable"), {"status": "unavailable"})
        self.assertEqual(processes({"entries": rows})["value"], {"entries": rows})

        for row in (None, {"path": "ok.exe"}, *({"pid": pid, "path": "ok.exe"}
                                               for pid in (None, True, -1, 2**32, "4"))):
            with self.subTest(row=row):
                result = processes({"total": 2, "entries": [row, rows[1]]})
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["value"]["enumeration"], "partial")
                self.assertEqual(result["value"]["executable_path_not_applicable"], [4])
        for value in ({"total": 0}, {"total": 0, "entries": None}, {"total": 1, "entries": []},
                      {"total": 0, "entries": [], "enumeration": "partial"}):
            with self.subTest(value=value):
                self.assertEqual(processes(value)["status"], "partial")

    def test_xp_sample_and_boolean_fields_have_the_same_coverage_in_both_formats(self):
        paths = [r"System32\netapi32.dll", r"System32\drivers\mrxsmb.sys"]
        files = [{"relative_path": name, "path": "C:\\Windows\\" + name, "version": "5.1.2600.2180"}
                 for name in paths]
        smb = {"server_sign": False, "client_sign": True}
        rdp = {"enabled": False, "nla": None}

        def check():
            sections = self.parse()["audit"]["sections"]
            for key in ("system_files", "smb", "remote_desktop"):
                self.assertEqual(sections[key]["status"], "collected", key)
                self.assertEqual(sections[key]["value"]["missing"], [])
            self.assertEqual(sections["remote_desktop"]["value"]["nla"], "not_applicable")
            self.assertIs(sections["remote_desktop"]["value"]["enabled"], False)
            self.assertEqual(sections["system_files"]["value"]["files"], files)

        self.document["inventory"].update(os="Microsoft Windows XP Professional", release="5.1.2600",
                                          build="2600", architecture="x86", service_pack=3)
        self.document["sections"] = {
            "system_files": {"status": "partial", "value": {
                "expected": paths, "scope": "system_sample", "files": files}},
            "smb": {"status": "partial", "value": smb},
            "remote_desktop": {"status": "partial", "value": rdp},
        }
        check()
        self.legacy_sections()
        self.document.update(system_files=files, configuration={"smb": smb, "remote_desktop": rdp})
        check()
        files[0]["version"] = " "
        smb["client_sign"] = 1
        sections = self.parse()["audit"]["sections"]
        self.assertEqual(sections["system_files"]["value"]["missing"], paths[:1])
        self.assertEqual(sections["smb"]["value"]["missing"], ["client_sign"])
        self.assertEqual(sections["system_files"]["status"], "partial")
        self.assertEqual(sections["smb"]["status"], "partial")
        self.document["system_files"] = []
        self.assertEqual(self.parse()["audit"]["sections"]["system_files"], {"status": "unavailable"})

    def test_other_samples_and_modern_registry_controls_keep_their_scope(self):
        files = {"expected": ["other.dll"], "scope": "system_sample", "files": []}
        self.document["sections"] = {
            "system_files": {"status": "partial", "value": files},
            "remote_desktop": {"status": "collected", "value": {"enabled": True, "nla": "false"}},
            "smb": {"status": "collected", "value": {"server_sign": 0, "client_sign": "true"}},
        }
        sections = self.parse()["audit"]["sections"]
        self.assertEqual(sections["system_files"], self.document["sections"]["system_files"])
        self.assertEqual(sections["remote_desktop"]["value"]["missing"], ["nla"])
        self.assertEqual(sections["remote_desktop"]["status"], "partial")
        self.assertEqual(sections["smb"], {"status": "unavailable"})

    def test_hardware_status_never_promotes_incomplete_or_unavailable_evidence(self):
        maximum = 2**64 - 1
        nic = {"dhcp": False, "addresses": ["192.0.2.5", "2001:db8::5"]}
        full = {"memory": maximum, "processors": [{"name": "CPU"}],
                "disks": [{"size": 1}, {"size": maximum}], "interfaces": [nic]}

        def hardware(status, data):
            self.document["sections"]["hardware"] = {"status": status, "value": data}
            return self.parse()["audit"]["sections"]["hardware"]

        for status in ("collected", "partial", "unavailable"):
            with self.subTest(status=status):
                self.assertEqual(hardware(status, full)["status"], status)
        self.assertEqual(hardware("collected", {**full, "disks": [], "interfaces": []})["status"], "collected")
        bad = [{"processors": []}, {"processors": [None]}, {"processors": {}}, {"disks": {}}, {"disks": [None]},
               {"interfaces": {}}, {"interfaces": [None]}, {"interfaces": [{"addresses": []}]},
               {"interfaces": [{**nic, "dhcp": 0}]}, {"interfaces": [{"dhcp": False}]},
               {"interfaces": [{**nic, "addresses": "192.0.2.5"}]}, {"interfaces": [{**nic, "addresses": [1]}]}]
        for value in (None, 0, True, False, -1, 1.0, "2", maximum + 1):
            bad.extend([{"memory": value}, {"disks": [{"size": 1}, {"size": value}]}])
        rows = [{**full, **override} for override in bad]
        rows.extend({k: v for k, v in full.items() if k != field} for field in full)
        for data in rows:
            with self.subTest(data=data):
                self.assertEqual(hardware("collected", data), {"status": "partial", "value": data})

    def test_native_snapshot_precision_survives_import_and_fractional_zeroes(self):
        for supplied, expected in [
            ("2026-12-02T08:00:00.0000001Z", "2026-12-02T08:00:00.000000100+00:00"),
            ("2026-12-02T08:00:00.7898512+08:00", "2026-12-02T08:00:00.789851200+08:00"),
            ("2026-12-02T08:00:00.2939403-03:30", "2026-12-02T08:00:00.293940300-03:30"),
            ("2026-12-02T08:00:00.123456789Z", "2026-12-02T08:00:00.123456789+00:00"),
            ("2026-12-02T08:00:00.123456000Z", "2026-12-02T08:00:00.123456+00:00"),
            ("2026-12-02T08:00:00.000000000Z", "2026-12-02T08:00:00+00:00"),
        ]:
            with self.subTest(stamp=supplied):
                self.document["captured_at"] = supplied
                self.assertEqual(self.parse()["facts_captured_at"], expected)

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
