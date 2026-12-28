import base64
import http.client
import json
import socket
import ssl
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock, patch
from uuid import uuid4
from xml.etree.ElementTree import fromstring

from auditledger import managed_audit_report, managed_collectors, managed_inventory, managed_linux_oval, managed_services
from auditledger import endpoint_agent_linux, oval_evaluator, topology, windows_audit
from auditledger import smb_file_search


def rpc_sections(*, empty_hardware=False):
    sections = {name: {"status": "collected", "value": {}} for name in windows_audit.SECTIONS}
    sections["local_accounts"]["value"] = {"accounts": []}
    sections["smb"]["value"] = {"server_sign": True, "client_sign": True}
    sections["remote_desktop"]["value"] = {"enabled": False, "nla": True}
    if not empty_hardware:
        sections["hardware"]["value"] = {"memory": 1073741824, "processors": [{"name": "CPU"}],
                                         "disks": [], "interfaces": []}
    return sections


class ManagedExtensionsTests(unittest.TestCase):
    def setUp(self):
        # Keep the synthetic hosts independent of local routes and VPN settings.
        self.enterContext(patch.object(managed_inventory, "collector_address", return_value=None))

    def test_linux_tls_response_shares_one_deadline(self):
        context = MagicMock()
        secured = context.wrap_socket.return_value.__enter__.return_value
        payload = json.dumps({"status": 200, "reply": {"request": None}}).encode()
        secured.recv.side_effect = [len(payload).to_bytes(4, "big"), payload]
        with (
            patch.object(endpoint_agent_linux.socket, "create_connection"),
            patch.object(endpoint_agent_linux.time, "monotonic", side_effect=[10, 11, 56]),
            self.assertRaises(TimeoutError),
        ):
            endpoint_agent_linux.tls_request("192.0.2.10", 8443, context, {"Authorization": "Fixture"}, "poll", None)
        self.assertEqual(secured.recv.call_count, 1)

    def test_agent_uses_https_retry_after_for_an_overloaded_server(self):
        context = MagicMock()
        connection = MagicMock()
        overloaded = MagicMock(status=503)
        overloaded.getheader.return_value = " 5 "
        success = MagicMock(status=200, length=0)
        success.read.return_value = b'{"saved":true}'
        connection.getresponse.side_effect = [overloaded, success]
        with (
            patch.object(endpoint_agent_linux.http.client, "HTTPSConnection", return_value=connection),
            patch.object(endpoint_agent_linux.time, "sleep") as sleep,
        ):
            acknowledgment = endpoint_agent_linux.upload_snapshot("192.0.2.10", context, {}, str(uuid4()), b"fixture")
        self.assertEqual(acknowledgment, {"saved": True})
        sleep.assert_called_once_with(5)

    def test_linux_legacy_socket_timeout_switches_channel(self):
        class LegacySocketTimeout(OSError):
            pass

        with (
            patch.object(endpoint_agent_linux.socket, "timeout", LegacySocketTimeout),
            patch.object(endpoint_agent_linux, "https_request", side_effect=LegacySocketTimeout),
            patch.object(endpoint_agent_linux, "tls_request", return_value={"request": None}) as fallback,
        ):
            self.assertEqual(endpoint_agent_linux.request("192.0.2.10", None, {}, "poll", fallback_port=8443),
                             {"request": None})
        fallback.assert_called_once_with("192.0.2.10", 8443, None, {}, "poll", None)

    def test_linux_upload_retries_temporary_routing_error(self):
        from errno import EHOSTUNREACH

        with (
            patch.object(endpoint_agent_linux, "request", side_effect=[OSError(EHOSTUNREACH, "temporary route"),
                                                                       {"saved": True}]) as request,
            patch.object(endpoint_agent_linux.time, "sleep") as sleep,
        ):
            self.assertEqual(endpoint_agent_linux.upload_snapshot("192.0.2.10", None, {}, str(uuid4()), b"fixture"),
                             {"saved": True})
        self.assertEqual(request.call_args_list[0], request.call_args_list[1])
        sleep.assert_called_once_with(2)

    def test_linux_upload_requires_explicit_saved_acknowledgment(self):
        receipt = str(uuid4())
        with (
            patch.object(endpoint_agent_linux, "request", side_effect=[{"saved": False}, {"saved": True}]) as request,
            patch.object(endpoint_agent_linux.time, "sleep") as sleep,
        ):
            reply = endpoint_agent_linux.upload_snapshot("192.0.2.10", None, {}, receipt, b"fixture")
        self.assertEqual(reply, {"saved": True})
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args_list[0], request.call_args_list[1])
        sleep.assert_called_once_with(2)

    def test_linux_upload_retries_when_fallback_tls_returns_service_unavailable(self):
        def response(status):
            body = json.dumps({"status": status, "reply": {"saved": True}}).encode()
            return [len(body).to_bytes(4, "big"), body]

        context = MagicMock()
        secured = context.wrap_socket.return_value.__enter__.return_value
        secured.recv.side_effect = [*response(503), *response(200)]
        with (
            patch.object(endpoint_agent_linux, "https_request", side_effect=ConnectionResetError),
            patch.object(endpoint_agent_linux.socket, "create_connection"),
            patch.object(endpoint_agent_linux.time, "sleep"),
        ):
            reply = endpoint_agent_linux.upload_snapshot("192.0.2.10", context, {"Authorization": "Fixture"},
                                                        str(uuid4()), b"fixture", fallback_port=8443)
        self.assertEqual(reply, {"saved": True})
        self.assertEqual(secured.sendall.call_count, 4)

    def test_linux_https_reports_an_incomplete_response_as_transport_error(self):
        from io import BytesIO

        connection = MagicMock()
        connection.makefile.return_value = BytesIO(b'HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n{"saved":')
        with (
            http.client.HTTPResponse(connection) as response,
            patch.object(endpoint_agent_linux.http.client, "HTTPSConnection") as client,
        ):
            response.begin()
            client.return_value.getresponse.return_value = response
            with self.assertRaises(http.client.IncompleteRead):
                endpoint_agent_linux.https_request("192.0.2.10", None, {}, "poll", None)

    def test_linux_agent_survives_invalid_request_id(self):
        class EndPoll(Exception):
            pass

        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "agent.json").write_text(json.dumps({
                "platform": "linux", "id": str(uuid4()), "credential": "fixture",
            }), encoding="utf-8")
            with (
                patch("sys.argv", ["endpoint_agent_linux.py", "192.0.2.10", "--state", directory]),
                patch.object(endpoint_agent_linux.platform, "system", return_value="Linux"),
                patch.object(endpoint_agent_linux.ssl, "create_default_context", return_value=MagicMock()),
                patch.object(endpoint_agent_linux, "request", return_value={"request": 123}),
                patch.object(endpoint_agent_linux.subprocess, "check_output") as collect,
                patch.object(endpoint_agent_linux.time, "sleep", side_effect=EndPoll),
                self.assertRaises(EndPoll),
            ):
                endpoint_agent_linux.main()
            collect.assert_not_called()

    def test_linux_agent_retries_upload_without_rescanning(self):
        class EndPoll(Exception):
            pass

        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            receipt = str(uuid4())
            (state / "agent.json").write_text(json.dumps({
                "platform": "linux", "id": str(uuid4()), "credential": "fixture",
            }), encoding="utf-8")

            def delay(seconds):
                if seconds == 12:
                    raise EndPoll

            with (
                patch("sys.argv", ["endpoint_agent_linux.py", "192.0.2.10", "--state", directory]),
                patch.object(endpoint_agent_linux.platform, "system", return_value="Linux"),
                patch.object(endpoint_agent_linux.ssl, "create_default_context", return_value=MagicMock()),
                patch.object(endpoint_agent_linux.subprocess, "check_output", return_value=b"fixture") as collect,
                patch.object(endpoint_agent_linux, "request", side_effect=[
                    {"request": receipt}, ConnectionResetError(), {"saved": True},
                ]) as request,
                patch.object(endpoint_agent_linux.time, "sleep", side_effect=delay),
                self.assertRaises(EndPoll),
            ):
                endpoint_agent_linux.main()
            collect.assert_called_once()
            self.assertEqual(request.call_count, 3)
            self.assertEqual(request.call_args_list[1], request.call_args_list[2])
            self.assertEqual(request.call_args_list[-1].args[3], f"result/{receipt}")

    def test_smb_file_search_matches_extensions_and_skips_reparse_points(self):
        attributes = smb_file_search.FileAttributes

        def entry(name, flags=0, size=12):
            return {"file_name": MagicMock(get_value=lambda: name.encode("utf-16-le")),
                    "file_attributes": MagicMock(get_value=lambda: flags),
                    "end_of_file": MagicMock(get_value=lambda: size)}

        tree = {"": [entry("bin", attributes.FILE_ATTRIBUTE_DIRECTORY),
                     entry("junction", attributes.FILE_ATTRIBUTE_DIRECTORY | attributes.FILE_ATTRIBUTE_REPARSE_POINT),
                     entry("note.txt"), entry("..\\outside.exe")],
                "bin": [entry("tool.EXE"), entry("store.msi"), entry("readme.txt")]}
        folder = smb_file_search.Folder(share="audit-files", extensions=["exe"])
        with patch.object(smb_file_search, "directory_entries", side_effect=lambda _, path: iter(tree[path])) as entries:
            result = smb_file_search.search_folder(tree, folder, float("inf"), 10)
        self.assertEqual(result["files"], [{"path": r"bin\tool.EXE", "size": 12}])
        self.assertEqual((result["status"], result["reparse_skipped"], result["errors"]), ("partial", 1, 1))
        self.assertEqual([call.args[1] for call in entries.call_args_list], ["", "bin"])

    def test_smb_unreachable_does_not_read_saved_password(self):
        profile = MagicMock(_audit_account=("approved",))
        folders = [smb_file_search.Folder(share="audit-files")]
        with (patch.object(managed_collectors.socket, "create_connection", side_effect=TimeoutError),
              patch.object(managed_collectors.audit_accounts, "password") as password):
            result = managed_collectors.read_smb_file_search(profile, "192.168.152.50", "VM", folders)
        self.assertEqual(result, {"status": "unavailable", "folders": []})
        password.assert_not_called()
        for data in ({"share": "C$"}, {"share": "audit-files", "path": r"bin\..\private"}):
            with self.assertRaises(ValueError):
                smb_file_search.Folder(**data)

    def test_smb_directory_is_opened_read_only(self):
        with patch.object(smb_file_search, "Open") as open_file:
            handle = open_file.return_value
            handle.file_attributes = 0
            handle.query_directory.return_value = []
            self.assertEqual(list(smb_file_search.directory_entries("tree", "bin")), [])
        access = smb_file_search.DirectoryAccessMask
        options = smb_file_search.CreateOptions
        arguments = handle.create.call_args.args
        self.assertEqual(arguments[1], access.FILE_LIST_DIRECTORY | access.FILE_READ_ATTRIBUTES)
        self.assertEqual(arguments[4], smb_file_search.CreateDisposition.FILE_OPEN)
        self.assertEqual(arguments[5], options.FILE_DIRECTORY_FILE | options.FILE_OPEN_REPARSE_POINT)
        handle.close.assert_called_once_with()

    def test_registered_rpc_snapshot_includes_smb_search(self):
        address, computer = "192.168.152.10", "node"
        profile = managed_inventory.HostProfile.model_validate({"username": "Audit", "transport": "rpc",
            "dns_suffixes": []}, context={"web_rpc": True})
        profile._rpc_targets = {address: computer}
        profile._audit_account = (uuid4(), uuid4(), uuid4())
        folders = [smb_file_search.Folder(share="audit-files")]
        profile._rpc_smb = {address: folders}
        candidate = {"asset": address, "hostname": computer, "computer": computer, "addresses": [address]}
        raw = json.dumps({"platform": "windows", "os": "Windows", "host": "NODE", "software": []}).encode()
        search = {"status": "complete", "folders": []}
        with (patch.object(managed_collectors, "read_winrm", return_value=("unavailable", None)),
              patch.object(managed_collectors, "read_rpc", return_value=("collected", raw)),
              patch.object(managed_collectors, "read_smb_file_search", return_value=search) as read_smb):
            _, report, _ = managed_inventory.collect_host(candidate, {"windows": profile},
                [ip_network("192.168.152.0/24")])
        read_smb.assert_called_once_with(profile, address, computer, folders)
        self.assertEqual(report["smb_file_search"], search)
        self.assertEqual(report["collection"]["sections"]["files.smb"], "collected")

    def collect_file_records(self, count):
        address, computer = "192.168.152.10", "node"
        profile = managed_inventory.HostProfile.model_validate({
            "username": "Audit", "transport": "rpc", "dns_suffixes": [],
        }, context={"web_rpc": True})
        profile._rpc_targets = {address: computer}
        profile._audit_account = (uuid4(), uuid4(), uuid4())
        coverage = {source: {"status": "complete", "records": 0}
                    for source in managed_inventory.WINDOWS_SOURCES}
        coverage["files"].update(all_local_disks=True, records=count)
        raw = json.dumps({
            "platform": "windows", "os": "Microsoft Windows 10 Pro", "host": "NODE",
            "release": "10.0.19045", "build": "19045", "architecture": "64-bit",
            "role": "workstation", "product_type": 1,
            "software": [{"name": f"file-{index}", "version": "1", "vendor": "Vendor",
                          "source": "files", "reference": rf"C:\Apps\{index:05}.exe"}
                         for index in range(count)],
            "software_coverage": coverage,
            "rpc_sections": rpc_sections(),
        }).encode()
        candidate = {"asset": address, "hostname": computer, "computer": computer,
                     "addresses": [address]}
        with (patch.object(managed_collectors, "read_winrm", return_value=("unavailable", None)),
              patch.object(managed_collectors, "read_rpc", return_value=("collected", raw))):
            outcome, report, _ = managed_inventory.collect_host(
                candidate, {"windows": profile}, [ip_network("192.168.152.0/24")])
        return outcome, report

    def test_software_cap_preserves_more_than_legacy_file_path_limit(self):
        outcome, report = self.collect_file_records(12_001)
        self.assertEqual(len(report["software"]), 12_001)
        references = {row["evidence"][0]["reference"] for row in report["software"]}
        self.assertEqual(len(references), 12_001)
        files = report["software_coverage"]["files"]
        self.assertEqual((files["status"], files["records"]), ("complete", 12_001))
        self.assertFalse(files.get("records_limited", False))
        self.assertNotIn("software_truncated", report["warnings"])
        self.assertEqual(outcome["status"], "complete")

    def test_software_cap_remains_bounded_and_marks_file_evidence_partial(self):
        outcome, report = self.collect_file_records(32_769)
        self.assertEqual(len(report["software"]), 32_768)
        self.assertIn("software_truncated", report["warnings"])
        files = report["software_coverage"]["files"]
        self.assertEqual((files["status"], files["records"]), ("partial", 32_768))
        self.assertTrue(files["limited"])
        self.assertTrue(files["records_limited"])
        self.assertEqual(outcome["status"], "partial")

    def test_workgroup_winrm_keeps_separate_smb_and_wmi_registry_evidence(self):
        address, computer = "192.168.152.10", "NODE"
        profile = managed_inventory.HostProfile.model_validate({"username": "Audit", "transport": "rpc",
            "dns_suffixes": []}, context={"web_rpc": True})
        profile._rpc_targets = {address: computer}
        profile._audit_account = (uuid4(), uuid4(), uuid4())
        folders = [smb_file_search.Folder(share="audit-files")]
        profile._rpc_smb = {address: folders}
        node = {"asset": address, "hostname": computer, "computer": computer, "addresses": [address]}
        facts = {"platform": "windows", "os": "Microsoft Windows 10 Pro", "host": computer,
                 "release": "10.0.19045", "build": "19045", "architecture": "64-bit", "role": "workstation",
                 "product_type": 1}
        primary = {**facts, "software": [], "software_coverage": {"registry": {"status": "unavailable"}}}
        for build, expected in (("19045", "collected"), ("19044", "untrusted")):
            with self.subTest(build=build):
                registry = {**facts, "build": build, "release": f"10.0.{build}",
                            "software": [{"name": "Test program", "version": "1.1", "source": "registry"}],
                            "software_coverage": {"registry": {"status": "complete"}}}
                with (patch.object(managed_collectors, "read_winrm", return_value=("collected", json.dumps(primary).encode())),
                      patch.object(managed_collectors, "read_rpc",
                                   return_value=("collected", json.dumps(registry).encode())) as read_rpc,
                      patch.object(managed_collectors, "read_smb_file_search",
                                   return_value={"status": "complete", "folders": []}) as read_smb,
                      patch.object(managed_inventory.windows_audit, "collect_sections",
                                   return_value={"sections": {}, "ports": []})):
                    _, report, _ = managed_inventory.collect_host(node, {"windows": profile},
                                                                  [ip_network("192.168.152.0/24")])
                read_smb.assert_called_once_with(profile, address, computer, folders)
                read_rpc.assert_called_once_with(profile, node, registry_only=True)
                self.assertEqual(report["collection"]["sections"]["files.smb"], "collected")
                self.assertEqual(report["collection"]["sections"]["registry.wmi"], expected)
                self.assertEqual([row["name"] for row in report["software"]],
                                 ["Test program"] if expected == "collected" else [])

    def test_rpc_directory_evidence_preserves_partial_status_and_scope(self):
        response = {"platform": "windows", "host": "NODE", "os": "Windows", "windows_directory": r"C:\WINDOWS",
                    "software": [], "software_coverage": {}}
        frame = {"directories": [{"path": r"C:\WINDOWS\System32\drivers", "status": "collected"},
                                 {"path": r"C:\WINDOWS\System32", "status": "partial"}],
                 "software": [{"source": "files", "reference": r"C:\WINDOWS\System32\drivers\sample.sys",
                               "name": "sample.sys", "version": "1.1"}]}
        managed_collectors.merge_rpc_directory_files(response, frame)
        report = managed_inventory.windows_report(json.dumps(response).encode(), rpc=True)
        files = report["software_coverage"]["files"]
        self.assertEqual((files["scope"], files["status"]), ("wmi_directories", "partial"))
        self.assertEqual([item["records"] for item in files["directories"]], [1, 0])
        self.assertEqual(report["software"][0]["version"], "1.1")
        frame["software"][0]["reference"] = r"C:\WINDOWS\System32\drivers\outside\sample.sys"
        with self.assertRaisesRegex(managed_collectors.CatalogError, "за пределами"):
            managed_collectors.merge_rpc_directory_files(response, frame)

    def test_old_agent_file_section_preserves_rows_and_never_promotes_partial_data(self):
        sample = {"files": [{"path": "fixture.dll", "version": "2.0"}], "folders": [{"status": "unavailable"}]}
        for outer, inner, status in (("collected", "collected", "collected"),
                                     ("collected", "partial", "partial"), ("partial", "collected", "partial")):
            saved = {"system_files": {"status": outer, "value": {"status": inner, "value": sample}}}
            normalized = windows_audit.normalize_sections(saved)
            self.assertEqual(windows_audit.section_value(saved, "system_files"), sample)
            self.assertEqual(normalized, {"system_files": {"status": status, "value": sample}})
            self.assertEqual(windows_audit.normalize_sections(normalized), normalized)
            self.assertEqual(saved["system_files"]["value"]["value"], sample)
        for section, value in (("system_files", {"status": "collected", "value": sample, "files": []}),
                               ("system_files", {"status": "collected", "value": {"files": [0], "folders": []}}),
                               ("processes", {"status": "collected", "value": sample})):
            direct = {section: {"status": "collected", "value": value}}
            self.assertEqual(windows_audit.normalize_sections(direct), direct)
            self.assertEqual(windows_audit.section_value(direct, section), value)

    def test_rpc_marks_only_known_pre_vista_sections_inapplicable(self):
        payload = {"platform": "windows", "host": "lab", "os": "Microsoft Windows XP Professional",
                   "release": "5.1.2600", "build": "2600", "architecture": "x86", "role": "workstation",
                   "product_type": 1, "rpc_sections": {"services": {"status": "unavailable", "reason": "access_denied"}}}
        for build, expected in (("2600", "not_applicable"), ("1234", "unavailable")):
            with self.subTest(build=build):
                report = managed_inventory.windows_report(json.dumps({**payload, "build": build}).encode(), rpc=True)
                sections = report["audit"]["sections"]
                self.assertEqual(sections["servicing"]["status"], expected)
                self.assertEqual(sections["uac"]["status"], expected)
                self.assertEqual(sections["services"], {"status": "unavailable", "reason": "access_denied"})
                self.assertIn("windows_audit_incomplete", report["warnings"])

    @staticmethod
    def rpc_secure_boot_report(secure_boot, *, empty_hardware=False):
        sections = rpc_sections(empty_hardware=empty_hardware)
        sections["secure_boot"] = secure_boot
        return managed_inventory.windows_report(json.dumps({
            "platform": "windows", "host": "lab", "os": "Microsoft Windows 10 Pro",
            "release": "10.0.19045", "build": "19045", "architecture": "x64", "role": "workstation",
            "product_type": 1, "rpc_sections": sections,
        }).encode(), rpc=True)

    def test_rpc_empty_hardware_is_partial_even_with_inapplicable_secure_boot(self):
        report = self.rpc_secure_boot_report({"status": "not_applicable"}, empty_hardware=True)
        self.assertEqual(report["audit"]["sections"]["hardware"]["status"], "partial")
        self.assertIn("windows_audit_incomplete", report["warnings"])

    def test_rpc_preserves_confirmed_secure_boot_not_applicable_without_warning(self):
        report = self.rpc_secure_boot_report({"status": "not_applicable"})
        self.assertEqual(report["audit"]["sections"]["secure_boot"], {"status": "not_applicable"})
        self.assertNotIn("windows_audit_incomplete", report["warnings"])

    def test_rpc_secure_boot_unavailable_still_warns(self):
        report = self.rpc_secure_boot_report({"status": "unavailable", "reason": "provider_unavailable"})
        self.assertEqual(report["audit"]["sections"]["secure_boot"],
                         {"status": "unavailable", "reason": "provider_unavailable"})
        self.assertIn("windows_audit_incomplete", report["warnings"])

    def test_rpc_rejects_unknown_secure_boot_statuses_as_unavailable(self):
        for secure_boot in ({"status": "unknown"}, {"status": "NOT_APPLICABLE"}, {"status": None}, {}):
            with self.subTest(secure_boot=secure_boot):
                report = self.rpc_secure_boot_report(secure_boot)
                self.assertEqual(report["audit"]["sections"]["secure_boot"], {"status": "unavailable"})
                self.assertIn("windows_audit_incomplete", report["warnings"])
                self.assertTrue(all(row["status"] in windows_audit.SECTION_STATUS
                                    for row in report["audit"]["sections"].values()))

    def test_new_nodes_keep_previous_zone_positions_and_links(self):
        start = datetime(2026, 12, 1, tzinfo=timezone.utc)
        later = start + timedelta(hours=1)
        server, old, new, another_zone = "192.168.152.1", "192.168.152.50", "192.168.152.20", "192.168.1.22"
        reports = [{"source": "audit-connection", "created_at": start, "summary": {"edges": [
            {"collector": server, "target": old, "transport": "rpc"},
        ]}}]
        before = topology.layout_zones(topology.build(reports, new_since=start), [])
        reports.append({"source": "audit-connection", "created_at": later, "summary": {"edges": [
            {"collector": server, "target": new, "transport": "winrm"},
            {"collector": server, "target": another_zone, "transport": "rpc"},
        ]}})
        graph = topology.build(reports, new_since=later)
        after = topology.layout_zones(graph, [])
        positions = {node["address"]: (node["id"], node["x"], node["y"]) for node in after["nodes"]}
        for node in before["nodes"]:
            self.assertEqual(positions[node["address"]], (node["id"], node["x"], node["y"]))
        self.assertEqual({node["address"] for node in after["nodes"] if node["new"]}, {new, another_zone})
        self.assertEqual(len(after["edges"]), 3)

    def test_topology_places_audit_server_above_its_observed_targets(self):
        server, first, second = "192.168.152.1", "192.168.152.50", "192.168.152.200"
        graph = topology.build([
            {"source": "managed-inventory", "summary": {"hosts": [
                {"address": first, "roles": ["workstation"]},
                {"address": second, "roles": ["workstation"]},
            ]}},
            {"source": "audit-connection", "summary": {"edges": [
                {"collector": server, "target": first, "transport": "winrm"},
                {"collector": server, "target": second, "transport": "rpc"},
            ]}},
        ])
        self.assertEqual([(edge["a"], edge["b"], edge["audit_only"]) for edge in graph["edges"]],
                         [(server, first, True), (server, second, True)])
        self.assertEqual(graph["groups"][0]["nodes"][0]["names"], ["AuditLedger"])
        self.assertEqual(graph["groups"][0]["nodes"][0]["role"], "server")
        placed = {node["address"]: node for node in topology.layout_zones(graph, ["192.168.152.0/24"])["nodes"]}
        self.assertLess(placed[server]["y"], placed[first]["y"])
        self.assertLess(placed[server]["y"], placed[second]["y"])

    def test_workgroup_open_ssh_falls_back_on_unavailability_and_denial(self):
        profile = managed_inventory.HostProfile.model_validate(
            {"transport": "rpc", "username": "Audit", "dns_suffixes": []}, context={"web_rpc": True}
        )
        asset, computer = "192.168.152.50", "lab-ten"
        profile._rpc_targets = {asset: computer}
        profile._audit_account = (uuid4(), uuid4(), uuid4())
        ssh = managed_inventory.WindowsSshTarget.model_validate({
            "project_id": uuid4(), "asset": asset, "computer": computer, "hostname": "lab-ten.example.test",
            "profile": {"transport": "ssh", "username": "AuditSSH", "dns_suffixes": ["example.test"],
                        "identity_file": str(Path.cwd() / "test-key"), "known_hosts": str(Path.cwd() / "trust")},
        })
        profile._rpc_ssh = {asset: (ssh.hostname, ssh.profile, False)}
        candidate = {"asset": asset, "hostname": computer, "computer": computer, "addresses": [asset]}
        raw = json.dumps({"platform": "windows", "host": computer, "os": "Windows 10"}).encode()
        for initial, reply, expected, should_use_rpc in (("unavailable", "collected", "ssh", False),
                ("unavailable", "unavailable", "rpc", True), ("unavailable", "untrusted", "ssh", False),
                ("denied", "denied", "rpc", True)):
            with self.subTest(reply=reply), \
                 patch.object(managed_collectors, "read_winrm", return_value=(initial, None)), \
                 patch.object(managed_collectors, "read_ssh", return_value=(reply, raw if reply == "collected" else None)) as read, \
                 patch.object(managed_collectors, "read_rpc", return_value=("collected", raw)) as rpc:
                outcome, report, _ = managed_inventory.collect_host(candidate, {"windows": profile},
                                                                     (ip_network("192.168.152.0/24"),))
                self.assertEqual(outcome["transport"], expected)
                self.assertEqual(outcome["winrm_status"], initial)
                self.assertEqual(outcome["ssh_status"], reply)
                self.assertEqual(read.call_args.args[1]["hostname"], "lab-ten.example.test")
                self.assertEqual(rpc.called, should_use_rpc)
                if reply == "untrusted":
                    self.assertIsNone(report)

    def test_workgroup_learns_and_rotates_ssh_key_through_verified_winrm(self):
        def public_key(value):
            return base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([value]) * 32).decode("ascii")

        asset, computer = "192.168.152.50", "lab-ten"
        hostname = "lab-ten.example.test"
        network = ip_network("192.168.152.0/24")
        profile = managed_inventory.HostProfile.model_validate(
            {"transport": "rpc", "username": "Audit", "dns_suffixes": []}, context={"web_rpc": True}
        )
        profile._rpc_targets = {asset: computer}
        profile._audit_account = (uuid4(), uuid4(), uuid4())
        candidate = {"asset": asset, "hostname": computer, "computer": computer, "addresses": [asset]}
        raw = json.dumps({"platform": "windows", "host": computer, "os": "Windows 10"}).encode()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "known_hosts"
            ssh = managed_inventory.HostProfile.model_validate({
                "transport": "ssh", "username": "AuditSSH", "dns_suffixes": ["example.test"],
                "identity_file": str(Path(folder) / "identity"), "known_hosts": str(path),
            })
            profile._rpc_ssh = {asset: (hostname, ssh, True)}
            presented = public_key(1)

            def connect_ssh(connection, target, platform):
                self.assertEqual((target["hostname"], target["asset"], platform), (hostname, asset, "windows"))
                pinned = Path(connection.known_hosts).read_text(encoding="ascii")
                return ("collected", raw) if pinned == f"{hostname} ssh-ed25519 {presented}\n" else ("untrusted", None)

            def winrm_key(key, host=computer):
                return "collected", json.dumps({"computer": host, "key": key}).encode()

            with patch.object(managed_collectors, "read_ssh", side_effect=connect_ssh) as connect, \
                 patch.object(managed_collectors, "read_winrm", return_value=winrm_key(presented)) as winrm, \
                 patch.object(managed_collectors, "read_rpc") as rpc:
                outcome, report, _ = managed_inventory.collect_host(candidate, {"windows": profile}, (network,))
                self.assertEqual(outcome["transport"], "ssh")
                self.assertEqual(report["host"], computer)
                self.assertIn("получен", outcome["detail"])
                winrm.assert_called_once_with(profile, candidate, script=managed_collectors.WINDOWS_SSH_HOST_KEY,
                                              workgroup=True)
                self.assertEqual(path.read_text(encoding="ascii"), f"{hostname} ssh-ed25519 {presented}\n")

                winrm.reset_mock()
                managed_inventory.collect_host(candidate, {"windows": profile}, (network,))
                winrm.assert_not_called()

                presented = public_key(2)
                winrm.return_value = winrm_key(presented)
                connect.reset_mock()
                outcome, report, _ = managed_inventory.collect_host(candidate, {"windows": profile}, (network,))
                self.assertEqual(connect.call_count, 2)
                self.assertEqual(report["host"], computer)
                self.assertIn("обновлён", outcome["detail"])
                key_after_rotation = path.read_bytes()
                self.assertIn(presented.encode("ascii"), key_after_rotation)

                presented = public_key(3)
                for reply, attempts in ((winrm_key(public_key(2)), 1),
                                        (winrm_key(public_key(4)), 2),
                                        (winrm_key(presented, "other-computer"), 1),
                                        (winrm_key("invalid-key"), 1),
                                        (("unavailable", None), 1),
                                        (("untrusted", None), 1)):
                    with self.subTest(reply=reply):
                        winrm.return_value = reply
                        connect.reset_mock()
                        outcome, report, _ = managed_inventory.collect_host(candidate, {"windows": profile}, (network,))
                        self.assertIsNone(report)
                        self.assertEqual(outcome["status"], "untrusted")
                        self.assertEqual(connect.call_count, attempts)
                        self.assertEqual(path.read_bytes(), key_after_rotation)
                rpc.assert_not_called()

    def test_winrm_host_key_probe_rejects_untrusted_tls_before_reading_password(self):
        asset, computer = "192.168.152.50", "lab-ten"
        profile = managed_inventory.HostProfile.model_validate(
            {"transport": "rpc", "username": "Audit", "dns_suffixes": []}, context={"web_rpc": True}
        )
        profile._rpc_targets = {asset: computer}
        profile._audit_account = (uuid4(), uuid4(), uuid4())
        candidate = {"asset": asset, "hostname": computer, "computer": computer, "addresses": [asset]}
        with patch.object(managed_collectors.socket, "create_connection") as tcp, \
             patch.object(managed_collectors.ssl, "create_default_context") as tls, \
             patch.object(managed_collectors.audit_accounts, "password") as password, \
             patch.object(managed_collectors, "bounded_command") as command:
            tls.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError("bad certificate")
            status, payload = managed_collectors.read_winrm(profile, candidate,
                script=managed_collectors.WINDOWS_SSH_HOST_KEY, workgroup=True)
            self.assertEqual((status, payload), ("untrusted", None))
            tcp.assert_called_once_with((asset, 5986), timeout=4)
            self.assertEqual(tls.return_value.wrap_socket.call_args.kwargs["server_hostname"], asset)
            password.assert_not_called()
            command.assert_not_called()

    def test_domain_winrm_http_is_an_opt_in_fallback_for_unavailable_https(self):
        profile = managed_inventory.HostProfile.model_validate({
            "transport": "winrm", "username": "Audit@example.test", "dns_suffixes": ["example.test"],
            "allow_winrm_http": True,
        }, context={"web_winrm": True})
        asset = "192.168.152.50"
        candidate = {"asset": asset, "hostname": "lab-ten.example.test", "addresses": [asset]}
        network = ip_network("192.168.152.0/24")
        raw = json.dumps({"platform": "windows", "host": "lab-ten", "os": "Windows 10"}).encode()
        for initial in ("unavailable", "denied", "untrusted"):
            with self.subTest(status=initial), patch.object(
                managed_collectors, "read_winrm", side_effect=[(initial, None), ("collected", raw)],
            ) as read:
                outcome, report, _ = managed_inventory.collect_host(candidate, {"windows": profile}, (network,))
                if initial == "unavailable":
                    self.assertEqual(outcome["transport"], "winrm-http")
                    self.assertEqual(report["collection"]["transport"], "winrm-http")
                    self.assertEqual(read.call_args.kwargs, {"use_http": True})
                else:
                    self.assertEqual(outcome["status"], initial)
                    self.assertIsNone(report)
                    read.assert_called_once_with(profile, candidate)

        profile._audit_account = (uuid4(), uuid4(), uuid4())
        with patch.object(managed_collectors.socket, "create_connection") as tcp, \
             patch.object(managed_collectors.ssl, "create_default_context") as tls, \
             patch.object(managed_collectors.audit_accounts, "password", return_value="fixture-password"), \
             patch.object(managed_collectors, "powershell", return_value="powershell.exe"), \
             patch.object(managed_collectors, "bounded_command", return_value=(0, raw, b"")) as run:
            self.assertEqual(managed_collectors.read_winrm(profile, candidate, use_http=True), ("collected", raw))
            tcp.assert_called_once_with((asset, 5985), timeout=4)
            tls.assert_not_called()
            sent = json.loads(run.call_args.args[1])
            self.assertEqual(sent["authentication"], "Kerberos")
            self.assertFalse(sent["use_ssl"])
            self.assertEqual(managed_collectors.read_winrm(profile, candidate, workgroup=True, use_http=True),
                             ("untrusted", None))
            run.assert_called_once()

    def test_coverage_preserves_wmi_denial_and_never_marks_qfe_complete(self):
        report = managed_inventory.windows_report(json.dumps({
            "platform": "windows", "host": "lab", "os": "Windows 10", "os_source": "wmi", "update_scope": "wmi_qfe",
            "rpc_sections": {"services": {"status": "unavailable", "reason": "access_denied", "value": {"entries": []}},
                             "tcp": {"status": "unavailable", "reason": "untrusted text"}},
        }).encode(), rpc=True)
        self.assertEqual(report["audit"]["sections"]["services"], {"status": "unavailable", "reason": "access_denied"})
        self.assertEqual(report["audit"]["sections"]["tcp"], {"status": "unavailable"})
        self.assertEqual(managed_inventory.inventory_receipt(report, "rpc")["sections"]["updates"], "partial")

    def test_appx_is_inapplicable_only_for_verified_older_windows(self):
        cases = (
            ("Windows XP Professional", "5.1.2600", "2600", "x86", "not_applicable"),
            ("Windows 7 Professional", "6.1.7601", "7601", "x64", "not_applicable"),
            ("Windows 10 Pro", "10.0.19045", "19045", "x64", "unavailable"),
            ("Windows 10 Pro", "6.1.7601", "7601", "x64", "unavailable"),
        )
        for caption, release, build, architecture, expected in cases:
            with self.subTest(caption=caption, release=release):
                report = managed_inventory.windows_report(json.dumps({
                    "platform": "windows", "host": "lab", "os": caption, "release": release,
                    "build": build, "architecture": architecture, "role": "workstation",
                    "software_coverage": {"appx": {"status": "not_applicable"}},
                }).encode(), rpc=True)
                self.assertEqual(report["software_coverage"]["appx"]["status"], expected)
                self.assertIn("windows_software_incomplete", report["warnings"])
                self.assertEqual(report["software_coverage"]["files"]["status"], "unavailable")

    def test_combined_rpc_group_preserves_host_bound_accounts_and_range(self):
        project = uuid4()
        group_ids = ["lab-xp", "lab-seven", "lab-ten"]
        addresses = ["192.168.152.134", "192.168.152.200", "192.168.152.50"]
        accounts, registries, members = {}, {}, []
        for index, (group_id, asset) in enumerate(zip(group_ids, addresses)):
            account, registry, revision = uuid4(), str(uuid4()), uuid4()
            accounts[str(account)] = {"id": account, "revision": revision, "username": f"Audit{index}"}
            registries[registry] = {"targets": {asset: group_id}, "sha256": str(index) * 64}
            members.append({"id": group_id, "name": group_id, "option": "web-rpc", "account": str(account),
                            "rpc_username": f"Audit{index}", "rpc_registry": {"id": registry, "sha256": str(index) * 64}})
        combined = {"id": "lab-combined", "name": "Three nodes", "option": "web-rpc-combined", "rpc_groups": group_ids}

        def groups():
            return managed_inventory.project_groups({}, [combined, *members], accounts, project=project, registries=registries)

        group = groups()[combined["id"]]
        network = ip_network("192.168.152.0/24")
        first, last = managed_inventory.validate_scope(group, "192.168.152.50-192.168.152.134", "windows")
        selected = managed_inventory.rpc_targets_in_scope(group.windows, first, last)
        self.assertEqual(selected, {addresses[0]: group_ids[0], addresses[2]: group_ids[2]})
        fingerprints = managed_inventory.group_fingerprint(group)
        for index, asset in enumerate(addresses):
            candidate = {"asset": asset, "hostname": group_ids[index], "computer": group_ids[index], "addresses": [asset]}
            host = {"platform": "windows", "host": group_ids[index], "os": "Windows", "software": [], "updates": []}
            with patch.object(managed_collectors, "read_winrm", return_value=("unavailable", None)), \
                 patch.object(managed_collectors, "read_rpc", return_value=("collected", json.dumps(host).encode())) as rpc:
                _, report, bound = managed_inventory.collect_host(candidate, group.profiles("windows"), (network,))
            self.assertEqual(report["host"], group_ids[index])
            self.assertEqual(bound.username, f"Audit{index}")
            self.assertEqual(rpc.call_args.args[0]._audit_account, (project, accounts[members[index]["account"]]["id"],
                                                                 accounts[members[index]["account"]]["revision"]))
        accounts[members[0]["account"]]["revision"] = uuid4()
        self.assertNotEqual(managed_inventory.group_fingerprint(groups()[combined["id"]]), fingerprints)
        second_registry = registries[members[1]["rpc_registry"]["id"]]
        second_registry["targets"][addresses[0]] = group_ids[0]
        self.assertNotIn(combined["id"], groups())

    def test_rpc_system_file_plan_keeps_each_observation_distinct(self):
        names = managed_collectors.RPC_SYSTEM_FILES

        def observation(name, status, **metadata):
            return {"relative_path": name, "path": "C:\\Windows\\" + name, "status": status, **metadata}

        document = {
            "platform": "windows", "host": "lab", "os": "Windows 10", "protocol": managed_collectors.INVENTORY_PROTOCOL,
            "rpc_sections": {"system_files": {"status": "partial", "value": {"files": [
                observation(names[0], "collected", version="10.0.1.2", size=1024),
                observation(names[1], "absent", version="10.0.1.2"),
                observation(names[2], "unavailable"),
                observation(names[3], "skipped"),
                observation(names[4], "collected", version="10.0.1.2"),
                observation(names[4], "absent"),
            ]}}},
        }
        sections = managed_inventory.windows_report(json.dumps(document).encode(), rpc=True)["audit"]["sections"]
        files = sections["system_files"]["value"]["files"]
        self.assertEqual([row["relative_path"] for row in files], list(names))
        self.assertEqual([row["status"] for row in files],
                         ["collected", "absent", "unavailable", "skipped", "unreported", "unreported"])
        self.assertEqual(files[0]["version"], "10.0.1.2")
        self.assertEqual(files[0]["size"], 1024)
        self.assertTrue(all("version" not in row for row in files[1:]))

    def test_rpc_protocol_rejects_an_answer_for_a_different_request(self):
        profile = managed_inventory.HostProfile.model_validate(
            {"transport": "rpc", "username": "Audit", "dns_suffixes": []}, context={"web_rpc": True}
        )
        profile._audit_account = ("test", "project", "account")

        def collect(command, payload, *, timeout, keep_timeout_output):
            request = json.loads(payload)
            self.assertTrue(keep_timeout_output)
            self.assertEqual(request["protocol"], managed_collectors.INVENTORY_PROTOCOL)
            self.assertEqual(request["system_file_plan"], list(managed_collectors.RPC_SYSTEM_FILES))
            return 0, json.dumps({"protocol": request["protocol"], "address": request["address"],
                                  "request_id": "0" * 32}).encode(), b""

        with patch.object(managed_collectors, "powershell", return_value="powershell.exe"), \
             patch.object(managed_collectors.socket, "create_connection"), \
             patch.object(managed_collectors.audit_accounts, "password", return_value="local-fixture"), \
             patch.object(managed_collectors, "bounded_command", side_effect=collect):
            with self.assertRaisesRegex(ValueError, "не соответствует текущему запросу"):
                managed_collectors.read_rpc(profile, {"asset": "192.0.2.10"})

    def test_rpc_keeps_verified_inventory_if_defender_times_out(self):
        profile = managed_inventory.HostProfile.model_validate(
            {"transport": "rpc", "username": "Audit", "dns_suffixes": []}, context={"web_rpc": True}
        )
        profile._audit_account = ("test", "project", "account")
        asset = {"asset": "192.0.2.10"}

        def collect(command, payload, *, timeout, keep_timeout_output):
            request = json.loads(payload)
            snapshot = json.dumps({
                "protocol": request["protocol"], "address": request["address"],
                "request_id": request["request_id"], "platform": "windows", "host": "Тестовый ПК", "os": "Windows 10",
                "software": [], "software_coverage": {},
                "rpc_sections": {
                    "services": ({"status": "unavailable", "reason": "access_denied"} if scenario == "services" else
                                 {"status": "collected", "value": {"entries": []}}),
                    "defender": {"status": "unavailable", "reason": "timeout"},
                },
            }, ensure_ascii=False).encode()
            output = b"AUDIT_RPC_CHECKPOINT " + snapshot + b"\r\n"
            if scenario == "truncated":
                raise subprocess.TimeoutExpired(command, timeout, output=output.rstrip())
            extra = {
                "software": [{"name": "Example MSI", "source": "msi"}],
                "coverage": {"msi": {"status": "partial", "records": 1},
                             "user_registry": {"status": "complete", "records": 0}},
            }
            output += b"AUDIT_RPC_SOFTWARE " + json.dumps(extra).encode() + b"\r\n"
            if scenario == "timeout":
                raise subprocess.TimeoutExpired(command, timeout, output=output + b"AUDIT_RPC_DEF")
            output += b'AUDIT_RPC_DEFENDER {"status":"partial","value":{"realtime":true}}\r\n'
            if scenario == "services":
                fallback = {"status": "complete", "value": {"scope": "registry_configuration",
                            "entries": [{"name": "CataloguedService", "startup": "Auto"}]}}
                return 0, output + b"AUDIT_RPC_SERVICES " + json.dumps(fallback).encode() + b"\r\n", b""
            files = {
                "software": [{"name": "portable.exe", "version": "1.2", "source": "files",
                              "reference": r"C:\portable.exe" if scenario == "finished" else r"C:\other\portable.exe"}],
                "coverage": {"status": "complete", "roots": ["C:\\"], "records": 99, "errors": 0},
            }
            return 0, output + b"AUDIT_RPC_ROOT_FILES " + json.dumps(files).encode() + b"\r\n", b""

        with patch.object(managed_collectors, "powershell", return_value="powershell.exe"), \
             patch.object(managed_collectors.socket, "create_connection"), \
             patch.object(managed_collectors.audit_accounts, "password", return_value="local-fixture"), \
             patch.object(managed_collectors, "bounded_command", side_effect=collect):
            for scenario in ("timeout", "finished", "truncated", "outside", "services"):
                with self.subTest(scenario=scenario):
                    if scenario == "truncated":
                        with self.assertRaises(subprocess.TimeoutExpired):
                            managed_collectors.read_rpc(profile, asset)
                        continue
                    if scenario == "outside":
                        with self.assertRaisesRegex(ValueError, "вне проверенного корня"):
                            managed_collectors.read_rpc(profile, asset)
                        continue
                    status, raw = managed_collectors.read_rpc(profile, asset)
                    self.assertEqual(status, "collected")
                    result = json.loads(raw)
                    self.assertEqual(result["host"], "Тестовый ПК")
                    if scenario == "services":
                        section = result["rpc_sections"]["services"]
                        self.assertEqual(section["status"], "partial")
                        self.assertEqual(section["reason"], "access_denied")
                        self.assertEqual(section["value"]["entries"][0]["name"], "CataloguedService")
                        continue
                    self.assertEqual(result["rpc_sections"]["services"]["status"], "collected")
                    self.assertEqual(result["software"][0]["source"], "msi")
                    self.assertEqual(result["software_coverage"]["user_registry"]["status"], "complete")
                    defender = result["rpc_sections"]["defender"]
                    if scenario == "timeout":
                        self.assertEqual(defender, {"status": "unavailable", "reason": "timeout"})
                    else:
                        self.assertEqual(defender["value"], {"realtime": True})
                        report = managed_inventory.windows_report(raw, rpc=True)
                        self.assertEqual(report["software_coverage"]["files"], {
                            "status": "partial", "roots": ["C:\\"], "records": 1, "errors": 0, "scope": "drive_roots",
                        })
                        self.assertEqual(report["software"][1]["evidence"][0]["reference"], r"C:\portable.exe")

    def test_rpc_unreachable_endpoint_does_not_decrypt_credentials(self):
        profile = managed_inventory.HostProfile.model_validate(
            {"transport": "rpc", "username": "Audit", "dns_suffixes": []}, context={"web_rpc": True}
        )
        profile._audit_account = ("test", "project", "account")
        with patch.object(managed_collectors, "powershell", return_value="powershell.exe"), \
             patch.object(managed_collectors.socket, "create_connection", side_effect=ConnectionRefusedError) as connect, \
             patch.object(managed_collectors.audit_accounts, "password") as password, \
             patch.object(managed_collectors, "bounded_command") as collect:
            result = managed_collectors.read_rpc(profile, {"asset": "192.0.2.10"})
        self.assertEqual(result, ("unavailable", None))
        connect.assert_called_once_with(("192.0.2.10", 135), timeout=4)
        password.assert_not_called()
        collect.assert_not_called()

    def test_rpc_inventory_accepts_localized_hostname_and_preserves_section_coverage(self):
        from ipaddress import ip_network

        name = "ADMIN-ПК"
        target = {"asset": "192.168.152.200", "hostname": "192.168.152.200", "computer": name.lower()}
        profile = managed_inventory.HostProfile.model_validate(
            {"transport": "rpc", "username": "Audit", "dns_suffixes": []}, context={"web_rpc": True}
        )
        response = {
            "platform": "windows", "host": name, "os": "Windows 7", "build": "7601",
            "software": [{"name": "Example Tool", "version": "1.0", "source": "registry", "reference": "HKLM\\Example"}],
            "software_coverage": {"registry": {"status": "complete", "records": 1}},
            "rpc_sections": {
                "services": {"status": "collected", "value": {"entries": [{"name": "Audit Service"}]}},
                "local_accounts": {"status": "partial", "value": {"accounts": [{"name": "Guest", "enabled": True,
                                                                              "builtin_rid": 501}]}},
            },
        }
        with patch.object(managed_collectors, "read_rpc", return_value=("collected", json.dumps(response).encode())):
            outcome, report, _ = managed_inventory.collect_host(target, {"windows": profile},
                                                                 (ip_network("192.168.152.0/24"),))
        self.assertEqual((outcome["hostname"], outcome["status"]), (name, "partial"))
        self.assertEqual(report["software"][0]["name"], "Example Tool")
        self.assertEqual(report["audit"]["sections"]["services"]["status"], "collected")
        self.assertEqual(report["audit"]["sections"]["password_policy"]["status"], "unavailable")
        self.assertEqual(report["collection"]["protocol"], managed_collectors.INVENTORY_PROTOCOL)
        self.assertEqual(report["collection"]["sections"]["services"], "collected")
        self.assertEqual(report["audit"]["findings"][0]["title"], "Встроенная гостевая учётная запись включена")

    def test_package_facts_preserve_manager_versions_and_distinguish_missing_objects(self):
        ns = {"d": oval_evaluator.oval.NS["d"], "s": oval_evaluator.oval.NS["s"]}
        ns["ld"], ns["ls"] = ns["d"] + "#linux", ns["s"] + "#linux"
        for manager, kind, datatype in (("rpm", "rpminfo", "evr_string"), ("dpkg", "dpkginfo", "debian_evr_string")):
            with self.subTest(manager=manager):
                rules = fromstring(f"""
                    <d:oval_definitions xmlns:d="{ns['d']}" xmlns:l="{ns['ld']}">
                      <d:objects>
                        <l:{kind}_object id="oval:test:obj:1" version="2"><l:name>example</l:name></l:{kind}_object>
                        <l:{kind}_object id="oval:test:obj:2" version="1"><l:name>absent</l:name></l:{kind}_object>
                        <l:{kind}_object id="oval:test:obj:3" version="1">
                          <l:name operation="pattern match">.*</l:name>
                        </l:{kind}_object>
                      </d:objects>
                    </d:oval_definitions>
                """)
                facts = managed_inventory.linux_report(
                    f"host\tlinux\nos\tLinux\nrelease\t6.1\nmanager\t{manager}\n"
                    "architecture\tamd64\nID\tastra\nVERSION_ID\t1.8\npkg\texample\t2:3.1~rc1-4\tamd64\n".encode())
                self.assertEqual((facts["distribution_id"], facts["distribution_version"]), ("astra", "1.8"))
                timestamp = "2026-01-01T00:00:00+00:00"
                doc = fromstring(managed_linux_oval.characteristics(rules, facts, timestamp))
                instance = doc.find(f"s:system_data/ls:{kind}_item/ls:evr", ns)
                self.assertEqual((instance.text, instance.get("datatype")), ("2:3.1~rc1-4", datatype))
                objects = doc.findall("s:collected_objects/s:object", ns)
                self.assertEqual([row.get("flag") for row in objects], ["complete", "does not exist"])
                self.assertEqual(oval_evaluator.coverage(rules, doc), {
                    "available": 2, "incomplete": 0, "missing": 1,
                    "examples": [{"id": "oval:test:obj:3", "version": "1", "status": "missing"}],
                })
                facts["warnings"].append("software_truncated")
                partial = fromstring(managed_linux_oval.characteristics(rules, facts, timestamp))
                self.assertEqual(oval_evaluator.coverage(rules, partial)["missing"], 3)

    def test_version_disagreement_excludes_windows_component_cache(self):
        registry = {"kind": "application", "name": "Example", "vendor": "Example Inc.", "version": "4.0",
                    "evidence": [{"source": "registry", "reference": "HKLM\\Example"}]}
        file = {**registry, "kind": "file", "version": "3.0",
                "evidence": [{"source": "files", "reference": r"C:\Program Files\Example\example.exe"}]}
        cached = {**file, "version": "2.0",
                  "evidence": [{"source": "files", "reference": r"C:\Windows\WinSxS\example.exe"}]}
        matches, = windows_audit.version_disagreements({"software": [registry, file, cached]})
        self.assertEqual({row["version"] for row in matches["observations"]}, {"4.0", "3.0"})
        self.assertEqual(windows_audit.version_disagreements({"software": [registry, cached]}), [])

    def test_linux_exports_include_oval_and_package_inventory(self):
        snapshot = {"id": "fixture", "asset": "192.0.2.10", "captured_at": "2026-01-01T00:00:00+00:00",
                    "report": {"software": [{"name": "example", "version": "1.0-1", "architecture": "amd64"}],
                               "linux_oval": {"results_sha256": "0" * 64, "total": 1, "results": [],
                                              "counts": {"non_vulnerability": 1}, "evaluation": {
                                                  "coverage": {"available": 1, "incomplete": 0, "missing": 0},
                                              }}}}
        rendered = managed_audit_report.render_html(snapshot)
        self.assertIn("Покрытие объектов OVAL", rendered)
        self.assertIn("Инвентаризация пакетов", rendered)
        self.assertIn("1.0-1", rendered)
        self.assertTrue(managed_audit_report.render(snapshot).startswith(b"%PDF-"))

    def test_telnet_records_banner_without_sending_data(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            server.settimeout(5)
            received = []

            def fixture():
                client, _ = server.accept()
                with client:
                    client.settimeout(5)
                    client.sendall(b"\xff\xfb\x01Example Telnet\r\n")
                    received.append(client.recv(64))

            worker = Thread(target=fixture, daemon=True)
            worker.start()
            target = managed_services.Service(kind="telnet", asset="127.0.0.1", port=server.getsockname()[1])
            self.assertEqual(managed_services.read("service", target)["banner"], "Example Telnet")
            worker.join(6)
        self.assertEqual(received, [b""])

    def test_odbc_uses_metadata_only_on_read_only_connection(self):
        target = managed_services.Service(kind="odbc", asset="192.0.2.5", dsn="Audit DB")
        with patch("pyodbc.connect") as connect:
            db = connect.return_value
            db.getinfo.side_effect = ["Example DB", "12.1"]
            self.assertEqual(managed_services.odbc_metadata(target), {"product": "Example DB", "version": "12.1"})
            connect.assert_called_once_with("DSN={Audit DB};", readonly=True, timeout=5)
            db.cursor.assert_not_called()
            db.close.assert_called_once()

    def test_directory_and_odbc_try_only_configured_alternatives(self):
        with tempfile.TemporaryDirectory() as directory:
            config = managed_services.Directory(hostname="dc.example.test", base_dn="DC=example,DC=test",
                                                username="inventory@example.test", password_file=str(Path(directory) / "password"),
                                                fallback_hosts=["backup.example.test", "unused.example.test"])
            service = managed_services.Service(kind="odbc", asset="192.0.2.5", dsn="Main DSN",
                                               fallback_dsns=["Backup DSN", "Unused DSN"])
            for action, settings, field, primary, alternate, response in (
                ("directory", config, "hostname", "dc.example.test", "backup.example.test", ["lab.example.test"]),
                ("service", service, "dsn", "Main DSN", "Backup DSN", {"product": "Example DB", "version": "12"}),
            ):
                with self.subTest(action=action), patch.object(managed_collectors, "bounded_command",
                        side_effect=[(1, b"", b"sensitive driver text"), (0, json.dumps(response).encode(), b"")]) as run:
                    attempts = []
                    self.assertEqual(managed_services.read(action, settings, attempts=attempts), response)
                    self.assertEqual([json.loads(call.args[1])[field] for call in run.call_args_list], [primary, alternate])
                    self.assertEqual(attempts, [{"endpoint": primary, "status": "unavailable"},
                                                {"endpoint": alternate, "status": "complete"}])

    def test_snmpv3_reads_fixed_oids_without_passing_secrets_on_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "snmp.conf").write_text("defAuthPassphrase fixture-secret\n", encoding="utf-8")
            target = managed_services.Service(kind="snmpv3", asset="192.0.2.5", snmp_user="inventory",
                                              snmp_config_dir=folder)
            output = b'.1.3.6.1.2.1.1.1.0 = "Example switch"\n.1.3.6.1.2.1.1.5.0 = No Such Object\n'
            with patch.object(managed_services.shutil, "which", return_value="snmpget"), patch.object(
                managed_services.managed_collectors, "bounded_command", return_value=(0, output, b""),
            ) as run:
                result = managed_services.snmp_metadata(target)
                command = run.call_args.args[0]
                self.assertEqual(command[-5:], ["udp:192.0.2.5:161", *managed_services.SNMP_FIELDS])
                self.assertEqual(command[:8], ["snmpget", "-v", "3", "-l", "authPriv", "-u", "inventory", "-a"])
                self.assertNotIn("fixture-secret", " ".join(command))
                self.assertEqual(run.call_args.kwargs["extra_env"], {"SNMPCONFPATH": folder, "MIBS": ""})
                self.assertEqual(result, {"port": 161, "facts": {"description": "Example switch"}, "status": "partial"})

    def test_directory_is_read_only_and_validates_tls_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "password"
            secret.write_text("fixture-secret", encoding="utf-8")
            config = managed_services.Directory(hostname="dc.example.test", base_dn="OU=PC,DC=example,DC=test",
                                                username="inventory@example.test", password_file=str(secret))
            with patch("ldap3.Connection") as connection, patch("ldap3.Tls") as tls, patch("ldap3.Server") as server:
                session = MagicMock()
                session.response = [{"type": "searchResEntry", "attributes": {"dNSHostName": ["PC.example.test."]}}]
                session.result = {"controls": {"1.2.840.113556.1.4.319": {"value": {"cookie": b""}}}}
                connection.return_value.__enter__.return_value = session
                self.assertEqual(managed_services.directory_hosts(config), ["pc.example.test"])
                self.assertTrue(connection.call_args.kwargs["read_only"])
                self.assertFalse(connection.call_args.kwargs["auto_referrals"])
                self.assertTrue(server.call_args.kwargs["use_ssl"])
                self.assertEqual(tls.call_args.kwargs["validate"], ssl.CERT_REQUIRED)
                self.assertEqual(tls.call_args.kwargs["valid_names"], ["dc.example.test"])
                self.assertEqual(session.search.call_args.args[0], config.base_dn)
