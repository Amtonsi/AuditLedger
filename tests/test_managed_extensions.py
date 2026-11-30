import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock, patch
from xml.etree.ElementTree import fromstring

from auditledger import managed_audit_report, managed_inventory, managed_linux_oval, managed_services
from auditledger import oval_evaluator, windows_audit


class ManagedExtensionsTests(unittest.TestCase):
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
