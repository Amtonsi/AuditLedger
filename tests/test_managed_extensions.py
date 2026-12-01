import base64
import json
import socket
import ssl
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
from auditledger import oval_evaluator, topology, windows_audit


class ManagedExtensionsTests(unittest.TestCase):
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

        def collect(command, payload, *, timeout):
            request = json.loads(payload)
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
