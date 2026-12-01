import base64
import json
from io import BytesIO
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import ip_network
from pathlib import Path
from threading import Event
from unittest.mock import patch
from uuid import UUID, uuid4
from xml.etree.ElementTree import fromstring
from zipfile import ZipFile

import httpx
import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from auditledger import auth, catalog, collect, consolidation, cve_baseline, export_signature, fleet_publish, maintenance
from auditledger import managed_collectors, managed_inventory, managed_services, oval_evaluator, server_jobs
from auditledger import retention, snapshot_storage, training, windows_audit
from auditledger.__main__ import add_project, grant_role
from auditledger.db import ROOT, connect, migrate, provision_runtime
from auditledger.model import canonical
from auditledger.oval_altex import WIN_DEF, WIN_FACTS
from auditledger.sources import bda, bdu, cve, nvd
from auditledger.sources.base import CatalogError
from test_network import CAPINFOS_CSV, IPV4_CSV, IPV6_CSV, NMAP_TYPED, NMAP_XML, OSQUERY_JSON, ZEEK_JSONL
from test_oval import OVAL_XML, SYSCHAR
from test_oval_altex import fixture as altex_fixture
from test_sources import BDU_SYNTHETIC


def until(check, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.15)
    raise AssertionError(f"Condition timed out in {timeout}s")


@unittest.skipUnless(os.getenv("AUDIT_TEST_DATABASE_URL"), "dedicated PostgreSQL test instance required")
class IntegrationTests(unittest.TestCase):
    def test_folder_snapshot_workflow(self):
        from test_windows_legacy import LegacyWindowsTest

        project = add_project("Снимки и имена узлов", "owner")
        folder = Path(self.logs.name) / "script-snapshots"
        folder.mkdir()
        key_path = Path(self.logs.name) / "offline-test.pem"
        key = export_signature.create_key(key_path, "Сборщик контрольных снимков")
        legacy = LegacyWindowsTest.xp_capture()
        legacy["dns_name"] = "TEST-XP.audit.example."
        legacy["coverage"]["services"] = "collected"
        legacy["services"] = [{"name": "DemoService", "state": "Running", "start_mode": "Auto"}]
        current = {"format": "auditledger-windows-offline/1", "platform": "windows", "sections": {},
                   "dns_name": "control-10.audit.example",
                   "inventory": {"platform": "windows", "os": "Microsoft Windows 10 Pro", "host": "CONTROL-10",
                                 "release": "10.0.19045", "build": "19045", "revision": 4000,
                                 "architecture": "64-bit", "role": "workstation", "product_type": 1}}
        for address, data in (("192.0.2.11", legacy), ("192.0.2.12", {
                **legacy, "host": "ПК-7", "dns_name": "пк-7.audit.example", "release": "6.1.7601", "build": "7601",
                "os": "Microsoft Windows 7 Professional", "service_pack": 1}), ("192.0.2.13", current),
                ("192.0.2.14", legacy)):
            prepared = Path(self.logs.name) / "script-input.json"
            prepared.write_bytes(canonical(data))
            published, = fleet_publish.publish(prepared, folder, "windows", "windows-snapshot", address=address,
                                               signing_key=key_path, project=project, source_id="lab-scripts")
        published.write_bytes(published.read_bytes() + b" ")
        self.node_manifest.write_text(json.dumps({"collections": [
            {"id": "lab-scripts", "project_id": str(project), "name": "Контрольные снимки",
             "path": str(folder), "collector_keys": [key.model_dump()]}
        ]}), encoding="utf-8")
        self.addCleanup(self.node_manifest.write_text, '{"sources":[]}', encoding="utf-8")
        url = f"/projects/{project}/network/snapshot-folder"
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertIn("v4-192.0.2.11.windows.windows-snapshot.json", response.text)
        self.assertNotIn(str(folder), response.text)
        self.assertEqual(self.client.get(url, params={"folder": "elsewhere"}).status_code, 404)
        self.assertEqual(self.client.post(url, data={"csrf": "invalid", "folder": "lab-scripts"}).status_code, 403)
        network_url = f"/projects/{project}/network"
        observations = b'''<nmaprun scanner="nmap">
          <host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
            <hostnames><hostname name="test-xp"/></hostnames></host>
          <host><status state="up"/><address addr="192.0.2.13" addrtype="ipv4"/>
            <hostnames><hostname name="control-10.other.example"/></hostnames></host>
        </nmaprun>'''
        self.assertEqual(self.client.post(network_url, data={"csrf": self.csrf, "source": "nmap"},
                                          files={"report": ("observation.xml", observations)}).status_code, 303)
        fields = {"csrf": self.csrf, "folder": "lab-scripts"}
        self.assertEqual(self.client.post(url, data=fields).status_code, 303)
        self.assertEqual(self.client.post(url, data=fields).status_code, 409)
        with patch.dict(os.environ, {"AUDIT_NODE_SOURCES_FILE": str(self.node_manifest)}):
            self.assertTrue(server_jobs.process_next())
        page = self.client.get(url)
        self.assertIn("Отчётов 3/4", page.text)
        self.assertIn("Подпись относится к другому файлу", page.text)
        with connect() as db:
            rows = db.execute("""
                SELECT id, report, transport FROM managed_inventory_snapshots
                WHERE project_id = %s AND transport = 'offline' ORDER BY asset
            """, (project,)).fetchall()
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1]["report"]["build"], "7601")
        self.assertEqual(rows[1]["report"]["node_identity"]["netbios_name"], "ПК-7")
        self.assertEqual(rows[1]["report"]["node_identity"]["dns_name"], "пк-7".encode("idna").decode() + ".audit.example")
        self.assertIn("windows_audit_incomplete", rows[2]["report"]["warnings"])
        self.assertEqual(rows[2]["report"]["input_signature"]["name"], "Сборщик контрольных снимков")
        self.assertEqual(rows[0]["report"]["node_identity"]["dns_name"], "test-xp.audit.example")
        topology = self.client.get(network_url + "/topology").text
        self.assertIn("test-xp.audit.example", topology)
        self.assertIn("TEST-XP", topology)
        self.assertIn("Имя DNS", topology)
        self.assertIn("Имена узла расходятся", topology)
        self.assertNotIn("192.0.2.12", topology)
        self.assertIn(f"/managed-inventory?report={rows[0]['id']}", topology)
        self.assertNotIn(f"/managed-inventory?report={rows[2]['id']}", topology)
        report_url = f"/projects/{project}/network/managed-inventory"
        report = self.client.get(report_url, params={"report": rows[0]["id"]})
        self.assertEqual(report.status_code, 200)
        self.assertIn("/network/snapshot-folder?run=", report.text)
        download = f"{report_url}/{rows[0]['id']}/download"
        self.assertTrue(self.client.get(download, params={"format": "pdf"}, timeout=30).content.startswith(b"%PDF-"))
        html_report = self.client.get(download, params={"format": "html"})
        self.assertIn("Сборщик контрольных снимков", html_report.text)
        self.assertIn("DemoService", html_report.text)
        self.assertNotIn("Подтверждённое соединение сервера", html_report.text)

    def test_delete_task_keeps_pdf_and_saved_run(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        project = add_project("Task history after deletion", "owner")
        path = f"/projects/{project}/tasks"
        csrf = {"csrf": self.csrf}
        self.assertEqual(self.client.post(path, data={**csrf, "name": "Retired task"}).status_code, 303)
        with connect() as db:
            task = db.execute("SELECT id FROM project_tasks WHERE project_id = %s", (project,)).fetchone()["id"]
        endpoint = f"{path}/{task}/delete"
        self.assertEqual(self.client.post(endpoint, data=csrf).status_code, 422)
        self.assertEqual(self.client.post(f"{path}/{task}/start", data=csrf).status_code, 303)
        with connect() as db:
            run = db.execute("SELECT id FROM server_operations WHERE task_id = %s", (task,)).fetchone()["id"]
        self.assertEqual(self.client.post(endpoint, data={**csrf, "confirmed": "1"}).status_code, 409)
        with connect() as db:
            result = {"known": 0, "received": 0, "range_size": 1, "counts": {}, "samples": []}
            db.execute("""
                UPDATE server_operations
                SET status = 'completed', started_at = now(), finished_at = now(), result = %s WHERE id = %s
            """, (Jsonb(result), run))
        response = self.client.post(endpoint, data={**csrf, "confirmed": "1"})
        self.assertEqual(response.status_code, 303)
        self.assertIn("История запусков", self.client.get(path).text)
        self.assertNotIn("Retired task</h3>", self.client.get(path).text)
        self.assertIn("Retired task", self.client.get(path).text)
        self.assertEqual(self.client.post(f"{path}/{task}/start", data=csrf).status_code, 404)
        with patch.dict(os.environ, {"AUDIT_EXPORT_ENCRYPTION_REQUIRED": "1"}), \
                TestClient(application, base_url="https://localhost", follow_redirects=False, client=("192.0.2.88", 9000)) as browser:
            self.assertEqual(browser.post("/login", data={"username": "owner", "password": self.password}).status_code, 303)
            report = browser.get(f"{path}/reports/{run}", params={"format": "pdf"})
            self.assertEqual(report.status_code, 200)
            self.assertEqual(report.headers["content-type"], "application/pdf")
            self.assertIn('.pdf"', report.headers["content-disposition"])
            self.assertTrue(report.content.startswith(b"%PDF-"))

    def test_linux_cpe_fallback_respects_the_active_catalog_and_exact_leaf(self):
        from auditledger import linux_cpe

        cpe = "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*"
        with connect() as db, db.transaction(force_rollback=True):
            revision = db.execute("""
                INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage)
                VALUES ('nvd-cve', %s, 'fixture-cpe', 'selection') RETURNING id
            """, ("3" * 64,)).fetchone()["id"]
            db.execute("INSERT INTO catalog_documents VALUES (%s, 'cpe.json', 'https://nvd.nist.gov/', %s, %s)",
                       (revision, b"fixture", "4" * 64))
            db.execute("UPDATE catalog_sources SET active_revision = %s WHERE name = 'nvd-cve'", (revision,))
            leaf = {"operator": "OR", "cpeMatch": [{"criteria": cpe, "vulnerable": True}]}
            for suffix, nodes in ((1, [leaf]), (2, [leaf, leaf])):
                db.execute("""
                    INSERT INTO catalog_records VALUES (%s, %s, 'vulnerability', %s, 'cpe.json', %s)
                """, (revision, f"CVE-2099-5000{suffix}", Jsonb({"configurations": [{"nodes": nodes}]}), "5" * 64))
            evaluated = linux_cpe.evaluate(db, cpe)
            self.assertEqual(evaluated["revision"], "fixture-cpe")
            self.assertEqual([(item["id"], item["status"]) for item in evaluated["findings"]],
                             [("CVE-2099-50001", "probable")])
            product_id, match_id = str(uuid4()), str(uuid4())
            criterion = {"criteria": cpe.replace(":24.04:", ":*:"), "versionEndIncluding": "24.04"}
            entries = (("nvd-cpe", "cpe", product_id, {"cpeName": cpe, "deprecated": False}),
                       ("nvd-match", "cpe_match", match_id,
                        {**criterion, "status": "Active", "matches": [{"cpeName": cpe, "cpeNameId": product_id}]}))
            for index, (source, kind, external_id, normalized) in enumerate(entries, 6):
                revision_id = db.execute("""
                    INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage)
                    VALUES (%s, %s, 'fixture-dictionary', 'selection') RETURNING id
                """, (source, str(index) * 64)).fetchone()["id"]
                db.execute("INSERT INTO catalog_documents VALUES (%s, 'link.json', 'https://nvd.nist.gov/', %s, %s)",
                           (revision_id, b"fixture", "4" * 64))
                db.execute("UPDATE catalog_sources SET active_revision = %s WHERE name = %s", (revision_id, source))
                db.execute("INSERT INTO catalog_records VALUES (%s, %s, %s, %s, 'link.json', %s)",
                           (revision_id, external_id, kind, Jsonb(normalized), "5" * 64))
            linked = {"operator": "OR", "cpeMatch": [{**criterion, "vulnerable": True,
                                                      "matchCriteriaId": match_id.upper()}]}
            db.execute("INSERT INTO catalog_records VALUES (%s, 'CVE-2099-50003', 'vulnerability', %s, 'cpe.json', %s)",
                       (revision, Jsonb({"configurations": [{"nodes": [linked]}]}), "5" * 64))
            self.assertEqual([item["id"] for item in linux_cpe.evaluate(db, cpe)["findings"]],
                             ["CVE-2099-50001", "CVE-2099-50003"])

    def test_project_report_template_is_fixed_at_enqueue_and_scoped(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        directory = Path(self.logs.name) / "template-exports"
        destination = directory / "nightly"
        destination.mkdir(parents=True)
        project = add_project("Проверка шаблона отчёта", "owner")
        path = f"/projects/{project}/tasks"
        templates = path + "/report-templates"
        form = {"csrf": self.csrf, "name": "Выпуск для руководителя", "sections": ["catalogs"]}
        with patch.dict(os.environ, {"AUDIT_REPORT_EXPORT_ROOT": str(directory.resolve())}), \
                TestClient(application, base_url=self.base, client=("127.0.0.1", 5500),
                           cookies=self.client.cookies, follow_redirects=False) as client:
            saved = client.post(templates, data=form)
            self.assertEqual(saved.status_code, 303, saved.text)
            self.assertIn(form["name"], client.get(templates).text)
            with connect() as db:
                template = db.execute("SELECT id FROM project_report_templates WHERE project_id = %s",
                                      (project,)).fetchone()["id"]
            task_form = {"csrf": self.csrf, "name": "Отчёт отдела", "export_directory": "nightly",
                         "export_format": "html", "report_template_id": str(template)}
            self.assertEqual(client.post(path, data={**task_form, "export_format": "xml"}).status_code, 422)
            self.assertEqual(client.post(f"/projects/{self.project}/tasks", data=task_form).status_code, 422)
            created = client.post(path, data=task_form)
            self.assertEqual(created.status_code, 303, created.text)
            edit = {**form, "name": "Другая редакция", "sections": ["nodes"]}
            with connect() as db:
                task = db.execute("SELECT id FROM project_tasks WHERE project_id = %s", (project,)).fetchone()["id"]
                db.execute("UPDATE project_tasks SET interval_minutes = 60, next_at = now() WHERE id = %s", (task,))
                server_jobs.queue_due(db)
                run = db.execute("SELECT id FROM server_operations WHERE task_id = %s", (task,)).fetchone()["id"]
            self.assertEqual(client.post(f"{templates}/{template}", data=edit).status_code, 303)

            def completed():
                server_jobs.process_next()
                with connect() as db:
                    return db.execute("SELECT result FROM server_operations WHERE id = %s AND status = 'completed'",
                                      (run,)).fetchone()

            result = until(completed)["result"]["report_export"]
            self.assertEqual(result["template"], form["name"])
            downloaded = client.get(f"{path}/reports/{run}", params={"format": "html"})
            self.assertEqual(downloaded.status_code, 200)
            self.assertEqual(downloaded.content, (destination / result["file"]).read_bytes())
            self.assertIn(form["name"], downloaded.text)
            self.assertNotIn("Результаты по узлам", downloaded.text)
            latest = client.get(f"{path}/reports/{run}", params={"format": "html", "template": str(template)})
            self.assertIn("Другая редакция", latest.text)
            self.assertIn("Результаты по узлам", latest.text)

    def test_managed_task_comparison_exports_reason_and_snapshot_provenance(self):
        project = add_project("Сравнение снимков отчёта", "owner")
        path = f"/projects/{project}/tasks/compare"
        asset = "192.0.2.50"
        finding = {"id": "CVE-2099-0050", "product": "Эталон", "vendor": "Example", "scope": "application",
                   "version": "1.1", "severity": "high", "applicability": {"status": "confirmed"}}
        runs, snapshots = [], []
        with connect() as db:
            actor = db.execute("SELECT id FROM users WHERE username = 'owner'").fetchone()["id"]
            task = db.execute("""
                INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform,
                                          interval_minutes, inventory_group)
                VALUES (%s,%s,%s,'Стенд','managed_inventory','windows',0,'fixed') RETURNING id
            """, (project, actor, actor)).fetchone()["id"]
            for offset in (0, 1):
                payload = {"name": "Стенд", "mode": "managed_inventory", "platform": "windows", "scope": asset,
                           "inventory_group": "fixed"}
                result = {"managed_inventory": {"discovered": 1, "received": 1, "checked": 1, "scheduled": 1,
                                               "outcomes": [{"asset": asset, "status": "complete"}]}}
                run = db.execute("""
                    INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, payload,
                                                  result, created_at, finished_at)
                    VALUES ('task',%s,%s,%s,'completed',%s,%s, now() + make_interval(secs => %s), now()) RETURNING id
                """, (project, task, actor, Jsonb(payload), Jsonb(result), offset)).fetchone()["id"]
                report = {"host": "system.test", "audit": {"catalogs": {"cve": {"content_sha256": "1" * 64}}}}
                if not offset:
                    report["audit"]["vulnerability_matches"] = [finding]
                else:
                    report["audit"]["applicability_review"] = [{**finding, "version": "1.2", "status": "not_applicable",
                                                                "reason": "Записана исправленная версия"}]
                digest = sha256(canonical(report)).hexdigest()
                snapshot = db.execute("""
                    INSERT INTO managed_inventory_snapshots(project_id, operation_id, asset, hostname, platform,
                                                            transport, identity, report, sha256)
                    VALUES (%s,%s,%s,'system.test','windows','winrm','AuditLedger',%s,%s) RETURNING id
                """, (project, run, asset, Jsonb(report), digest)).fetchone()["id"]
                runs.append(run)
                snapshots.append((snapshot, digest))
        selection = {"baseline": str(runs[0]), "current": str(runs[1])}
        page = self.client.get(path, params=selection)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Записана исправленная версия", page.text)
        self.assertIn("Устранено", page.text)
        html = self.client.get(path, params={**selection, "format": "html"})
        self.assertEqual(html.status_code, 200)
        for snapshot, digest in snapshots:
            self.assertIn(str(snapshot), html.text)
            self.assertIn(digest, html.text)
        self.assertTrue(self.client.get(path, params={**selection, "format": "pdf"}).content.startswith(b"%PDF-"))
        self.assertEqual(self.client.get(f"/projects/{self.project}/tasks/compare", params=selection).status_code, 404)

    def test_managed_snapshot_search_subnet_and_page_order(self):
        project = add_project("Поиск снимков", "owner")
        path = f"/projects/{project}/network/managed-inventory"
        with connect() as db:
            actor = db.execute("SELECT id FROM users WHERE username = 'owner'").fetchone()["id"]
            for target in (project, self.other):
                task = db.execute("""
                    INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
                    VALUES (%s, %s, %s, 'QA', 'inventory', 'windows', 0) RETURNING id
                """, (target, actor, actor)).fetchone()["id"]
                run = db.execute("""
                    INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, payload)
                    VALUES ('task', %s, %s, %s, 'queued', '{}') RETURNING id
                """, (target, task, actor)).fetchone()["id"]
                if target == project:
                    rows = [(f"192.0.2.{host}", f"узел-{host:03}") for host in range(1, 54)]
                    rows.append(("2001:db8:23::1", "ipv6-test"))
                else:
                    rows = [("192.0.2.200", "isolated-test")]
                for asset, hostname in rows:
                    db.execute("""
                        INSERT INTO managed_inventory_snapshots(project_id, operation_id, asset, hostname, platform,
                                                                transport, identity, report, sha256)
                        VALUES (%s, %s, %s, %s, 'windows', 'winrm', 'AuditLedger', '{}', %s)
                    """, (target, run, asset, hostname, "1" * 64))

        def hosts(page):
            self.assertEqual(page.status_code, 200)
            return re.findall(r'<td><code>([^<]+)</code></td>', page.text)

        params = {"q": "УЗЕЛ", "subnet": "192.0.2.8/24", "sort": "subnet_asc"}
        first = self.client.get(path, params=params)
        self.assertEqual(hosts(first), [f"192.0.2.{host}" for host in range(1, 51)])
        next_link = re.search(r'<a href="([^"]+)" rel="next">', first.text)[1].replace("&amp;", "&")
        self.assertIn("subnet=192.0.2.8%2F24", next_link)
        self.assertEqual(hosts(self.client.get(next_link)), ["192.0.2.51", "192.0.2.52", "192.0.2.53"])
        latest = self.client.get(path, params={**params, "sort": "subnet_desc"})
        self.assertEqual(hosts(latest), [f"192.0.2.{host}" for host in range(53, 3, -1)])
        self.assertEqual(hosts(self.client.get(path, params={"q": "192.0.2.2"})), ["192.0.2.2"])
        self.assertEqual(hosts(self.client.get(path, params={"subnet": "2001:DB8:23::/64"})), ["2001:db8:23::1"])
        invalid = self.client.get(path, params={"subnet": "192.0.2.0/99"})
        self.assertEqual(hosts(invalid), [])
        self.assertIn("Укажите подсеть в формате CIDR", invalid.text)

    def test_task_at_local_time_exports_once_to_configured_directory(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        directory = Path(self.logs.name) / "evidence-exports"
        directory.mkdir()
        destination = directory / "nightly"
        destination.mkdir()
        project = add_project("Проверка заданий по дате", "owner")
        path = f"/projects/{project}/tasks"
        with patch.dict(os.environ, {"AUDIT_REPORT_EXPORT_ROOT": str(directory.resolve())}), \
                TestClient(application, base_url=self.base, client=("127.0.0.1", 5500),
                           cookies=self.client.cookies, follow_redirects=False) as client:
            form = {"csrf": self.csrf, "name": "Выгрузка по времени", "start_at": "2099-01-01T09:30",
                    "timezone": "Asia/Irkutsk", "export_directory": "nightly", "export_format": "xml"}
            response = client.post(path, data={**form, "export_directory": "../escape"})
            self.assertEqual(response.status_code, 422)
            response = client.post(path, data=form)
            self.assertEqual(response.status_code, 303, re.findall(r'<p[^>]*role="alert"[^>]*>([^<]+)', response.text))
            with connect() as db:
                task = db.execute("SELECT id, next_at FROM project_tasks WHERE project_id = %s",
                                  (project,)).fetchone()
                self.assertEqual(task["next_at"], datetime(2099, 1, 1, 1, 30, tzinfo=timezone.utc))
            self.assertEqual(client.post(f"{path}/{task['id']}/pause", data={"csrf": self.csrf}).status_code, 303)
            with connect() as db:
                self.assertIsNone(db.execute("SELECT next_at FROM project_tasks WHERE id = %s",
                                             (task["id"],)).fetchone()["next_at"])
            self.assertEqual(client.post(f"{path}/{task['id']}/resume", data={"csrf": self.csrf}).status_code, 303)
            with connect() as db:
                db.execute("UPDATE project_tasks SET next_at = now() WHERE id = %s", (task["id"],))

            def completed():
                server_jobs.process_next()
                with connect() as db:
                    return db.execute("SELECT id, result FROM server_operations WHERE task_id = %s AND status = 'completed'",
                                      (task["id"],)).fetchone()

            run = until(completed)
            with connect() as db:
                server_jobs.queue_due(db)
                self.assertEqual(db.execute("SELECT count(*) AS total FROM server_operations WHERE task_id = %s",
                                            (task["id"],)).fetchone()["total"], 1)
            exported, = destination.iterdir()
            self.assertEqual(exported.name, run["result"]["report_export"]["file"])
            downloaded = client.get(f"{path}/reports/{run['id']}", params={"format": "xml"})
            self.assertEqual(downloaded.content, exported.read_bytes())

    def test_administrator_mfa_blocks_password_sessions_and_replay(self):
        from fastapi.testclient import TestClient
        from auditledger import mfa
        from auditledger.app import application

        username, password = "administrator-mfa-test", secrets.token_urlsafe(24)
        with connect() as db:
            administrator = db.execute("INSERT INTO users(username, password_hash, server_admin) "
                                       "VALUES (%s, %s, true) RETURNING id",
                                       (username, auth.make_password(password))).fetchone()["id"]
            db.execute("INSERT INTO memberships(project_id, user_id, role) VALUES (%s, %s, 'administrator')",
                       (self.project, administrator))
        original, _ = auth.login(username, password, "192.0.2.122")
        with tempfile.TemporaryDirectory() as location:
            key = Path(location) / "mfa.key"
            material = Path(location) / "enrollment.txt"
            snapshot_storage.create_key(key)
            settings = {"AUDIT_ADMIN_MFA_REQUIRED": "1", "AUDIT_MFA_KEY_FILE": str(key)}
            with patch.dict(os.environ, settings), patch.object(mfa.time, "time", return_value=900000000):
                with TestClient(application, base_url="https://localhost", follow_redirects=False,
                                client=("192.0.2.123", 5555)) as browser:
                    route = "/api/v1/session"
                    browser.cookies.set(auth.SECURE_COOKIE, original)
                    self.assertEqual(browser.get(route).status_code, 401)
                    credentials = {"username": username, "password": password}
                    self.assertEqual(browser.post("/login", data=credentials).headers["location"], "/account/mfa")
                    self.assertEqual(browser.get(route).status_code, 403)
                    mfa.prepare(username, material)
                    parts = material.read_text(encoding="utf-8").splitlines()
                    seed = base64.b32decode(parts[2].split(": ")[1])
                    recovery = parts[4]
                    self.assertEqual(browser.post("/login", data=credentials).headers["location"], "/account/mfa")
                    page = browser.get("/account/mfa")
                    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
                    activation = mfa.totp(seed, 900000000 // 30)
                    self.assertEqual(browser.post("/account/mfa", data={"csrf": "invalid", "otp": activation}).status_code, 403)
                    self.assertEqual(browser.post("/account/mfa", data={"csrf": csrf, "otp": activation}).status_code, 303)
                    self.assertEqual(browser.post("/login", data=credentials).status_code, 401)
                    self.assertEqual(browser.post("/login", data={**credentials, "otp": activation}).status_code, 401)
                    with patch.object(mfa.time, "time", return_value=900000030):
                        active = mfa.totp(seed, 900000030 // 30)
                        self.assertEqual(browser.post("/login", data={**credentials, "otp": active}).status_code, 303)
                        self.assertEqual(browser.get(route).status_code, 200)
                        self.assertEqual(browser.post("/login", data={**credentials, "otp": active}).status_code, 401)
                    self.assertEqual(browser.post("/login", data={**credentials, "otp": recovery}).status_code, 303)
                    self.assertEqual(browser.post("/login", data={**credentials, "otp": recovery}).status_code, 401)
                with connect() as db:
                    row = db.execute("SELECT secret, activated_at, recovery_hashes FROM account_mfa WHERE user_id = %s",
                                     (administrator,)).fetchone()
                    self.assertNotIn(seed, bytes(row["secret"]))
                    self.assertIsNotNone(row["activated_at"])
                    self.assertEqual(len(row["recovery_hashes"]), 7)

    def test_server_mfa_policy_and_personal_factor_controls(self):
        from contextlib import ExitStack

        from fastapi.testclient import TestClient
        from auditledger import mfa
        from auditledger.app import application

        self.addCleanup(self.reset_mfa_policy)
        name, delegated, password = "mfa-policy-admin", "mfa-policy-project-admin", secrets.token_urlsafe(24)
        with connect() as db:
            for user_name, server_admin in ((name, True), (delegated, False)):
                account = db.execute("INSERT INTO users(username, password_hash, server_admin) "
                                     "VALUES (%s, %s, %s) RETURNING id",
                                     (user_name, auth.make_password(password), server_admin)).fetchone()
                if not server_admin:
                    db.execute("INSERT INTO memberships VALUES (%s, %s, 'administrator')", (self.project, account["id"]))
        with ExitStack() as stack:
            location = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            key, material = location / "key", location / "enrollment"
            snapshot_storage.create_key(key)
            stack.enter_context(patch.dict(os.environ, AUDIT_ADMIN_MFA_REQUIRED="0", AUDIT_MFA_KEY_FILE=str(key)))
            clock = stack.enter_context(patch.object(mfa.time, "time", return_value=900000000))
            browser = stack.enter_context(TestClient(application, base_url="https://localhost", follow_redirects=False,
                                                      client=("192.0.2.81", 5555)))
            project = stack.enter_context(TestClient(application, base_url="https://localhost", follow_redirects=False,
                                                      client=("192.0.2.82", 5555)))
            route = "/settings/security"
            credentials = {"username": name, "password": password}
            delegated_credentials = {"username": delegated, "password": password}
            self.assertEqual(project.post("/login", data=delegated_credentials).headers["location"], "/welcome")
            project_csrf = project.get("/api/v1/session").json()["csrf"]
            self.assertEqual(project.get(route).status_code, 403)
            self.assertEqual(project.post(route, data={"mode": "required", "csrf": project_csrf,
                                                       "password": password, "otp": "000000"}).status_code, 403)
            self.assertEqual(browser.post("/login", data=credentials).headers["location"], "/welcome")
            csrf = browser.get("/api/v1/session").json()["csrf"]
            self.assertEqual(browser.post(route, data={"mode": "required", "csrf": csrf,
                                                       "password": password, "otp": "000000"}).status_code, 403)
            mfa.prepare(name, material)
            seed = base64.b32decode(material.read_text(encoding="utf-8").splitlines()[2].split(": ")[1])
            self.assertEqual(browser.post("/login", data=credentials).headers["location"], "/account/mfa")
            page = browser.get("/account/mfa")
            csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
            otp = mfa.totp(seed, clock.return_value // 30)
            self.assertEqual(browser.post("/account/mfa", data={"csrf": csrf, "otp": otp}).status_code, 303)
            clock.return_value += 30
            otp = mfa.totp(seed, clock.return_value // 30)
            self.assertEqual(browser.post("/login", data={**credentials, "otp": otp}).status_code, 303)
            csrf = browser.get("/api/v1/session").json()["csrf"]
            self.assertIn('aria-checked="false"', browser.get(route).text)
            self.assertIn("Включить требование MFA", browser.get(route + "?change=1").text)
            form = {"mode": "required", "password": password, "csrf": csrf, "otp": otp}
            self.assertEqual(browser.post(route, data={**form, "csrf": "invalid"}).status_code, 403)
            self.assertEqual(browser.post(route, data=form).status_code, 422)
            clock.return_value += 30
            form["otp"] = mfa.totp(seed, clock.return_value // 30)
            self.assertEqual(browser.post(route, data=form).status_code, 303)
            self.assertIn('aria-checked="true"', browser.get(route).text)
            self.assertIn("Отключить требование MFA", browser.get(route + "?change=1").text)
            self.assertEqual(project.get("/api/v1/session").status_code, 401)
            self.assertEqual(project.post("/login", data=delegated_credentials).headers["location"], "/account/mfa")
            clock.return_value += 30
            form["otp"] = mfa.totp(seed, clock.return_value // 30)
            personal = {key: value for key, value in form.items() if key != "mode"}
            self.assertEqual(browser.post("/account/mfa/disable", data=personal).status_code, 403)
            self.assertEqual(browser.post(route, data={**form, "mode": "optional"}).status_code, 303)
            self.assertEqual(project.post("/login", data=delegated_credentials).headers["location"], "/welcome")
            self.assertEqual(browser.post("/login", data=credentials).status_code, 401)
            clock.return_value += 30
            personal["otp"] = mfa.totp(seed, clock.return_value // 30)
            self.assertEqual(browser.post("/account/mfa/disable", data=personal).status_code, 303)
            self.assertEqual(browser.get("/api/v1/session").status_code, 401)
            self.assertEqual(browser.post("/login", data=credentials).headers["location"], "/welcome")
            with connect() as db:
                events = db.execute("SELECT event FROM audit_events WHERE event IN "
                                    "('mfa_policy_required','mfa_policy_optional','mfa_disabled') ORDER BY id")
                self.assertEqual([row["event"] for row in events],
                                 ["mfa_policy_required", "mfa_policy_optional", "mfa_disabled"])

    def reset_mfa_policy(self):
        with connect() as db:
            db.execute("UPDATE administrator_mfa_policy SET required = NULL WHERE singleton")
        # Enabling MFA also revokes the project owner's shared fixture session.
        cls = type(self)
        token, _ = auth.login("owner", cls.password, "192.0.2.83")
        cls.client.cookies.set(auth.COOKIE, token, domain="127.0.0.1", path="/")
        cls.csrf = cls.client.get("/api/v1/session").json()["csrf"]
        cls.auth_headers = {"X-CSRF-Token": cls.csrf}

    def test_web_first_mfa_switch_and_user_management(self):
        from fastapi.testclient import TestClient
        from auditledger import audit_accounts, mfa
        from auditledger.app import application

        self.addCleanup(self.reset_mfa_policy)
        url = "https://localhost"
        name, target = "web-settings-admin", "web-settings-new-user"
        password, initial, changed = (secrets.token_urlsafe(24) for _ in range(3))
        with connect() as db:
            db.execute("INSERT INTO users(username, password_hash, server_admin) VALUES (%s, %s, true)",
                       (name, auth.make_password(password)))
        key = Path(self.logs.name) / "web-settings-mfa.key"
        snapshot_storage.create_key(key)
        settings = {"AUDIT_MFA_KEY_FILE": str(key), "AUDIT_ADMIN_MFA_REQUIRED": "0"}
        with patch.dict(os.environ, settings), \
                TestClient(application, base_url=url, follow_redirects=False, client=("192.0.2.91", 9001)) as admin, \
                TestClient(application, base_url=url, follow_redirects=False, client=("192.0.2.92", 9002)) as employee:
            credentials = {"username": name, "password": password}
            self.assertEqual(admin.post("/login", data=credentials).status_code, 303)
            csrf = admin.get("/api/v1/session").json()["csrf"]
            policy = "/settings/security"
            enrollment = policy + "/mfa/connect"
            self.assertIn('aria-checked="false"', admin.get(policy).text)
            self.assertIn("Получить ключ", admin.get(policy + "?change=1").text)
            self.assertEqual(admin.post(enrollment, data={"csrf": "wrong", "password": password}).status_code, 403)
            start = admin.post(enrollment, data={"csrf": csrf, "password": password})
            self.assertEqual(start.status_code, 200)
            self.assertEqual(start.headers["cache-control"], "no-store")
            self.assertIn('aria-checked="false"', start.text)
            encoded = re.search(r'id="mfa-setup-key"[^>]+value="([A-Z2-7]+)"', start.text)[1]
            ticket = re.search(r'name="ticket" value="([^"]+)"', start.text)[1]
            secret = base64.b32decode(encoded)
            now = int(time.time()) // 30
            previous, code = (mfa.totp(secret, step) for step in (now - 1, now))
            invalid = next(f"{i:06d}" for i in range(3) if f"{i:06d}" not in {previous, code})
            details = {"csrf": csrf, "password": password, "ticket": ticket}
            self.assertEqual(admin.post(enrollment, data={**details, "otp": invalid}).status_code, 422)
            self.assertIn('aria-checked="false"', admin.get(policy).text)
            confirmed = admin.post(enrollment, data={**details, "otp": code})
            self.assertEqual(confirmed.status_code, 200)
            self.assertIn('aria-checked="true"', confirmed.text)
            self.assertIn("Резервные коды входа", confirmed.text)
            self.assertNotIn(encoded, confirmed.text)
            self.assertNotIn("Резервные коды входа", admin.get(policy).text)
            self.assertEqual(admin.post(enrollment, data={**details, "otp": code}).status_code, 409)
            with patch.object(mfa.time, "time", return_value=(now + 1) * 30):
                disable = admin.post(policy, data={"csrf": csrf, "password": password, "mode": "optional",
                                                   "otp": mfa.totp(secret, now + 1)})
            self.assertEqual(disable.status_code, 303)
            self.assertIn('aria-checked="false"', admin.get(policy).text)

            users = "/settings/users"
            creation = {"csrf": csrf, "username": target, "role": "user", "password": initial,
                        "confirmation": initial}
            self.assertEqual(employee.get(users).status_code, 401)
            self.assertIn("Создать проект", admin.get("/").text)
            created_project = admin.post("/projects", data={"csrf": csrf, "name": "Web Settings Project"})
            self.assertEqual(created_project.status_code, 303)
            self.assertIn("Web Settings Project", admin.get(created_project.headers["location"]).text)
            tasks = created_project.headers["location"] + "/tasks"
            self.assertEqual(admin.post(tasks + "/subnets", data={"csrf": csrf,
                                                                 "subnets": "192.0.2.0/26\n2001:db8::/64"}).status_code, 303)
            self.assertIn('value="192.0.2.0/26"', admin.get(tasks).text)
            self.assertIn('value="2001:db8::/64"', admin.get(tasks).text)
            draft = {"csrf": csrf, "name": "Test subnet", "scope": "203.0.113.3"}
            self.assertEqual(admin.post(tasks, data={**draft, "scope_preset": "203.0.113.0/26"}).status_code, 422)
            self.assertEqual(admin.post(tasks, data={**draft, "scope_preset": "192.0.2.0/26"}).status_code, 303)
            self.assertIn("192.0.2.0/26", admin.get(tasks).text)
            with patch.dict(os.environ, {snapshot_storage.KEY_SETTING: str(key)}):
                profile = {"csrf": csrf, "name": "QA operator", "username": "AuditOnly", "password": initial}
                self.assertEqual(admin.post(tasks + "/audit-accounts", data=profile).status_code, 303)
                view = admin.get(tasks).text
                self.assertIn("QA operator", view)
                self.assertNotIn(initial, view)
                self.assertIn('<option value="managed_inventory">Аудит</option>', admin.get(tasks).text)
                with connect() as db:
                    project_id = UUID(created_project.headers["location"].rsplit("/", 1)[-1])
                    account = next(iter(audit_accounts.listing(db, project_id).values()))
                    encrypted = db.execute("SELECT encrypted_password FROM audit_accounts WHERE id = %s",
                                           (account["id"],)).fetchone()["encrypted_password"]
                    self.assertNotIn(initial.encode(), bytes(encrypted))
                draft = {"csrf": csrf, "name": "QA group", "account": str(account["id"])}
                with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": ""}):
                    saved = admin.post(tasks + "/inventory-groups", data=draft)
                    self.assertEqual(saved.status_code, 303)
                    view = admin.get(saved.headers["location"]).text
                    self.assertIn('id="task-inventory-groups" class="task-window-editor" open', view)
                    self.assertIn("Группа сохранена.", view)
                    self.assertIn("QA group · Черновик", view)
                    self.assertIn('id="task-inventory-groups" class="task-window-editor" open', admin.get(tasks + "?groups=1").text)
                    self.assertIn('aria-label="Удалить группу QA group"', view)
                    missing = admin.post(tasks + "/inventory-groups", data={**draft, "account": str(uuid4())})
                    self.assertEqual(missing.status_code, 422)
                    self.assertIn("Эта учётная запись недоступна.", missing.text)
                with connect() as db:
                    group = db.execute("SELECT inventory_groups FROM projects WHERE id = %s",
                                       (project_id,)).fetchone()["inventory_groups"][0]
                    self.assertEqual(group["account"], str(account["id"]))
                    self.assertEqual(group["option"], "")
                saved_task = {"csrf": csrf, "name": "QA group task", "mode": "managed_inventory",
                              "scope": "192.0.2.0/26", "inventory_group": group["id"], "interval": "60"}
                with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": ""}):
                    created = admin.post(tasks, data=saved_task)
                    self.assertEqual(created.status_code, 303)
                    view = admin.get(created.headers["location"]).text
                    self.assertIn(f'<option value="{group["id"]}">QA group · черновик</option>', view)
                    self.assertIn("Подключите профиль доступа в настройках группы", view)
                    with connect() as db:
                        saved = db.execute("""
                            SELECT id, next_at, inventory_group, interval_minutes FROM project_tasks
                            WHERE project_id = %s AND name = %s
                        """, (project_id, saved_task["name"])).fetchone()
                    task_id = saved["id"]
                    self.assertIn(f'disabled aria-describedby="audit-setup-{task_id}">Запустить</button>', view)
                    self.assertIn(f'?edit={task_id}&amp;groups=1#task-inventory-groups', view)
                    self.assertEqual(saved["inventory_group"], group["id"])
                    self.assertEqual(saved["interval_minutes"], 60)
                    self.assertIsNone(saved["next_at"])
                    self.assertIn(f'<option value="{group["id"]}" selected>QA group · черновик</option>',
                                  admin.get(tasks, params={"edit": task_id}).text)
                    for action in ("start", "resume"):
                        self.assertEqual(admin.post(tasks + f"/{task_id}/{action}", data={"csrf": csrf}).status_code, 409)
                    with connect() as db:
                        self.assertIsNone(db.execute("SELECT 1 FROM server_operations WHERE task_id = %s",
                                                     (task_id,)).fetchone())
                configuration = Path(self.logs.name) / "web-inventory-profile.json"
                configuration.write_text(json.dumps({"groups": [{
                    "id": "qa-approved", "project_id": str(project_id), "name": "Approved Windows",
                    "networks": ["192.0.2.0/26", "192.0.2.64/26"],
                    "windows": {"transport": "winrm", "username": "AuditOnly", "dns_suffixes": ["qa.example"],
                                "password_file": str(configuration.with_suffix(".secret"))},
                }]}), encoding="utf-8")
                with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": str(configuration)}):
                    selection = {"csrf": csrf, "name": "QA group", "group_id": group["id"],
                                 "option": "qa-approved|192.0.2.0/26", "account": str(account["id"])}
                    self.assertNotIn(group["id"], managed_inventory.groups_for(project_id))
                    self.assertEqual(admin.post(tasks + "/audit-accounts", data={**profile,
                                                                                  "name": "QA mismatch",
                                                                                  "username": "OtherLogin"}).status_code, 303)
                    with connect() as db:
                        other = next(key for key, row in audit_accounts.listing(db, project_id).items()
                                     if row["username"] == "OtherLogin")
                    wrong = admin.post(tasks + "/inventory-groups", data={**selection, "account": other,
                                                                            "name": "QA failed edit"})
                    self.assertEqual(wrong.status_code, 422)
                    self.assertIn("Для выбранного профиля нужна учётная запись с логином AuditOnly.", wrong.text)
                    self.assertIn('value="QA failed edit"', wrong.text)
                    self.assertNotIn(group["id"], managed_inventory.groups_for(project_id))
                    self.assertEqual(admin.post(tasks + "/inventory-groups", data=selection).status_code, 303)
                    attached = managed_inventory.groups_for(project_id)[group["id"]]
                    self.assertEqual(attached.networks, ["192.0.2.0/26"])
                    self.assertEqual(audit_accounts.password(*attached.windows._audit_account), initial)
                    group_delete = tasks + f"/inventory-groups/{group['id']}/delete"
                    self.assertEqual(admin.post(group_delete, data={"csrf": "wrong"}).status_code, 403)
                    self.assertIn(f'{tasks}/{task_id}/start', admin.get(tasks).text)
                    blocked = admin.post(group_delete, data={"csrf": csrf})
                    self.assertEqual(blocked.status_code, 409)
                    self.assertIn("Группа используется в задании «QA group task».", blocked.text)
                    with connect() as db:
                        past = db.execute("""
                            UPDATE project_tasks SET scheduled_start = '2020-01-02 14:30:00+00', next_at = NULL WHERE id = %s
                            RETURNING scheduled_start
                        """, (task_id,)).fetchone()["scheduled_start"]
                    edit_url = tasks + f"/{task_id}/edit"
                    unavailable = admin.post(edit_url, data={**saved_task, "inventory_group": ""})
                    self.assertEqual(unavailable.status_code, 422)
                    self.assertIn("Для режима «Аудит» выберите группу в этом проекте.", unavailable.text)
                    updated = admin.post(edit_url, data={**saved_task, "mode": "inventory", "start_at": "2020-01-02T14:30"})
                    self.assertEqual(updated.status_code, 303)
                    self.assertIn("Задание сохранено.", admin.get(updated.headers["location"]).text)
                    with connect() as db:
                        updated_task = db.execute("SELECT mode, scheduled_start, next_at FROM project_tasks WHERE id = %s",
                                                  (task_id,)).fetchone()
                    self.assertEqual(updated_task, {"mode": "inventory", "scheduled_start": past, "next_at": None})
                    self.assertEqual(admin.post(tasks + f"/{task_id}/delete", data={"csrf": csrf, "confirmed": "1"}).status_code, 303)
                    delete = tasks + f"/audit-accounts/{account['id']}/delete"
                    self.assertIn('aria-label="Удалить учётную запись QA operator"', admin.get(tasks).text)
                    self.assertEqual(admin.post(delete, data={"csrf": "wrong"}).status_code, 403)
                    removed = admin.post(delete, data={"csrf": csrf})
                    self.assertEqual(removed.status_code, 303)
                    page = admin.get(removed.headers["location"]).text
                    self.assertIn("Учётная запись удалена.", page)
                    self.assertNotIn("QA operator", page)
                    self.assertNotIn(group["id"], managed_inventory.groups_for(project_id))
                    self.assertEqual(admin.post(delete, data={"csrf": csrf}).status_code, 404)
                    erased = admin.post(group_delete, data={"csrf": csrf})
                    self.assertEqual(erased.status_code, 303)
                    page = admin.get(erased.headers["location"]).text
                    self.assertIn("Группа удалена.", page)
                    self.assertNotIn('aria-label="Удалить группу QA group"', page)
                    self.assertEqual(admin.post(group_delete, data={"csrf": csrf}).status_code, 404)
                with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": ""}), \
                     patch.object(managed_collectors, "powershell", return_value="powershell.exe"):
                    self.assertIn('value="web-winrm"', admin.get(tasks).text)
                    self.assertEqual(admin.post(tasks + "/audit-accounts", data={**profile, "name": "QA domain",
                                                                                  "username": r"CORP\AuditReader"}).status_code, 303)
                    with connect() as db:
                        domain_id = next(code for code, row in audit_accounts.listing(db, project_id).items()
                                         if row["label"] == "QA domain")
                    winrm = {"csrf": csrf, "name": "QA web Windows", "option": "web-winrm", "account": domain_id,
                             "winrm_network": "10.42.0.0/24", "winrm_suffix": "corp.example"}
                    response = admin.post(tasks + "/inventory-groups", data={**winrm, "winrm_network": "192.0.2.0/24"})
                    self.assertEqual(response.status_code, 422)
                    self.assertIn("частной IPv4-подсети", response.text)
                    missing_account = admin.post(tasks + "/inventory-groups", data={**winrm, "account": ""})
                    self.assertEqual(missing_account.status_code, 422)
                    self.assertIn("доменную учётную запись", missing_account.text)
                    self.assertEqual(admin.post(tasks + "/inventory-groups", data=winrm).status_code, 303)
                    available, = managed_inventory.groups_for(project_id).values()
                    self.assertEqual(available.networks, ["10.42.0.0/24"])
                    self.assertIsNone(available.windows.password_file)
                    self.assertEqual(audit_accounts.password(*available.windows._audit_account), initial)
                    web_task = {**saved_task, "name": "QA web task", "inventory_group": available.id,
                                "scope": "10.42.0.12", "interval": "0"}
                    denied = admin.post(tasks, data={**web_task, "scope": "10.43.0.12"})
                    self.assertEqual(denied.status_code, 422)
                    self.assertEqual(admin.post(tasks, data=web_task).status_code, 303)
                    with connect() as db:
                        web_id = db.execute("SELECT id FROM project_tasks WHERE project_id = %s AND name = %s",
                                            (project_id, web_task["name"])).fetchone()["id"]
                    start = admin.post(tasks + f"/{web_id}/start", data={"csrf": csrf})
                    self.assertEqual(start.status_code, 303)
                    with connect() as db:
                        queued = db.execute("SELECT status, payload FROM server_operations WHERE task_id = %s",
                                            (web_id,)).fetchone()
                    self.assertEqual(queued["status"], "queued")
                    self.assertEqual(queued["payload"]["inventory_group_sha256"], managed_inventory.group_fingerprint(available))
                    self.assertEqual(admin.post(tasks + f"/{web_id}/cancel", data={"csrf": csrf}).status_code, 303)
                    self.assertEqual(admin.post(tasks + "/audit-accounts", data={**profile, "name": "QA local",
                                                                                  "username": "LocalAudit"}).status_code, 303)
                    with connect() as db:
                        local_id = next(code for code, row in audit_accounts.listing(db, project_id).items()
                                        if row["label"] == "QA local")
                    self.assertIn('value="web-rpc"', admin.get(tasks).text)
                    rpc = {"csrf": csrf, "name": "QA RPC", "option": "web-rpc", "account": local_id}
                    self.assertEqual(admin.post(tasks + "/inventory-groups", data=rpc).status_code, 303)
                    rpc_group = next(group for group in managed_inventory.groups_for(project_id).values()
                                     if group.name == "QA RPC")
                    self.assertEqual(rpc_group.windows.transport, "rpc")
                    rpc_task = {**web_task, "name": "QA RPC task", "inventory_group": rpc_group.id}
                    for scope in ("192.0.2.12", "127.0.0.1"):
                        self.assertEqual(admin.post(tasks, data={**rpc_task, "scope": scope}).status_code, 422)
                    self.assertEqual(admin.post(tasks, data=rpc_task).status_code, 303)
                    with connect() as db:
                        rpc_id = db.execute("SELECT id FROM project_tasks WHERE project_id = %s AND name = %s",
                                            (project_id, rpc_task["name"])).fetchone()["id"]
                    self.assertEqual(admin.post(tasks + f"/{rpc_id}/start", data={"csrf": csrf}).status_code, 303)
                    fixture = json.dumps({"platform": "windows", "host": "WORKSTATION", "os": "Windows 10",
                                          "role": "workstation", "release": "10.0.19045", "build": "19045",
                                          "architecture": "64-bit", "warnings": ["software_unavailable"],
                                          "software": [], "updates": ["KB1234"]}).encode("utf-8")
                    with patch.object(managed_inventory, "rpc_computer", return_value=""), \
                         patch.object(managed_collectors, "read_rpc", return_value=("collected", fixture)) as collect_rpc:
                        self.assertTrue(server_jobs.process_next())
                    collect_rpc.assert_called_once()
                    profile, candidate = collect_rpc.call_args.args
                    self.assertEqual((profile.username, candidate["asset"], candidate["computer"]),
                                     ("LocalAudit", "10.42.0.12", ""))
                    with connect() as db:
                        row = db.execute("""
                            SELECT s.*, o.result FROM managed_inventory_snapshots s
                            JOIN server_operations o ON o.id = s.operation_id WHERE o.task_id = %s
                        """, (rpc_id,)).fetchone()
                    self.assertEqual((row["transport"], row["hostname"]), ("rpc", "WORKSTATION"))
                    self.assertEqual(row["result"]["managed_inventory"]["outcomes"][0]["status"], "partial")

                    range_task = {**rpc_task, "scope": "10.42.0.0/24", "parallelism": "1"}
                    self.assertEqual(admin.post(tasks + f"/{rpc_id}/edit", data=range_task).status_code, 303)
                    discovery = admin.post(tasks + f"/{rpc_id}/start", data={"csrf": csrf})
                    self.assertEqual(discovery.status_code, 303)
                    names = {"range_size": 256, "scheduled": 256, "checked": 256,
                             "hosts": [{"asset": "10.42.0.12", "hostname": "lab-first"}]}
                    with patch.object(managed_inventory, "discover", return_value=names) as resolve, \
                         patch.object(managed_collectors, "read_rpc") as no_login, \
                         patch.object(managed_collectors, "read_winrm") as no_winrm:
                        self.assertTrue(server_jobs.process_next())
                    self.assertTrue(resolve.call_args.kwargs["names_only"])
                    no_login.assert_not_called()
                    no_winrm.assert_not_called()
                    discovery_page = admin.get(discovery.headers["location"])
                    self.assertIn("Показаны имена из DNS.", discovery_page.text)
                    self.assertIn("lab-first", discovery_page.text)

                    inventory = tasks.removesuffix("/tasks") + "/network/coverage/inventory"
                    upload = {"csrf": csrf, "kind": "cmdb", "name": "QA Windows registry"}
                    hosts = b"IP,Hostname\n10.42.0.12,first\n10.42.0.13,second\n10.42.1.11,other\n10.42.0.14,\n"
                    self.assertEqual(admin.post(inventory, data=upload, files={"inventory": ("nodes.csv", hosts)}).status_code, 303)
                    with connect() as db:
                        registry_id = next(iter(managed_inventory.rpc_registries(db, project_id)))
                    group_endpoint = tasks + "/inventory-groups"
                    binding = {**rpc, "group_id": rpc_group.id, "rpc_registry": registry_id}
                    self.assertEqual(admin.post(group_endpoint, data=binding).status_code, 303)
                    self.assertEqual(admin.post(tasks + f"/{rpc_id}/start", data={"csrf": csrf}).status_code, 303)

                    def rpc_fixture(_profile, target):
                        metadata = {**json.loads(fixture), "host": target["computer"].upper()}
                        return "collected", json.dumps(metadata).encode()

                    with patch.object(managed_collectors, "read_winrm", return_value=("unavailable", None)), \
                         patch.object(managed_collectors, "read_rpc", side_effect=rpc_fixture) as collect_range:
                        self.assertTrue(server_jobs.process_next())
                    self.assertEqual({(call.args[1]["asset"], call.args[1]["computer"]) for call in collect_range.call_args_list},
                                     {("10.42.0.12", "first"), ("10.42.0.13", "second")})
                    with connect() as db:
                        last = db.execute("SELECT result FROM server_operations WHERE task_id = %s ORDER BY created_at DESC LIMIT 1",
                                          (rpc_id,)).fetchone()["result"]["managed_inventory"]
                    self.assertEqual((last["range_size"], last["scheduled"], last["checked"], last["received"]), (256, 2, 2, 2))
                    for scope in ("", "10.0.0.0/8"):
                        self.assertEqual(admin.post(tasks + f"/{rpc_id}/edit", data={**rpc_task, "scope": scope}).status_code, 303)
                        self.assertEqual(admin.post(tasks + f"/{rpc_id}/start", data={"csrf": csrf}).status_code, 303)
                        with patch.object(managed_collectors, "read_winrm", return_value=("unavailable", None)), \
                             patch.object(managed_collectors, "read_rpc", side_effect=rpc_fixture) as collect_all:
                            self.assertTrue(server_jobs.process_next())
                        self.assertEqual({call.args[1]["asset"] for call in collect_all.call_args_list},
                                         {"10.42.0.12", "10.42.0.13", "10.42.1.11"})

                    authorized = managed_inventory.groups_for(project_id)[rpc_group.id]
                    windows_target = {"asset": "10.42.0.12", "hostname": "first", "computer": "first", "addresses": ["10.42.0.12"]}
                    networks = tuple(map(ip_network, authorized.networks))
                    with patch.object(managed_collectors, "read_winrm", return_value=("denied", None)), \
                         patch.object(managed_collectors, "read_rpc", side_effect=rpc_fixture) as retry:
                        outcome, report, _ = managed_inventory.collect_host(windows_target, authorized.profiles("windows"), networks)
                    self.assertEqual((outcome["winrm_status"], outcome["transport"], report["host"]), ("denied", "rpc", "FIRST"))
                    retry.assert_called_once()
                    with patch.object(managed_collectors, "read_winrm", return_value=("untrusted", None)), \
                         patch.object(managed_collectors, "read_rpc") as no_retry:
                        outcome, report, _ = managed_inventory.collect_host(windows_target, authorized.profiles("windows"), networks)
                    self.assertEqual((outcome["status"], outcome["transport"], report), ("untrusted", "winrm", None))
                    no_retry.assert_not_called()

                    _, response = rpc_fixture(authorized.windows, windows_target)
                    full = {**json.loads(response), "software_coverage": {"registry": {"status": "complete"}}}
                    with patch.object(managed_collectors, "read_winrm", return_value=("collected", json.dumps(full).encode())) as use_winrm, \
                         patch.object(managed_collectors, "read_rpc") as skip_rpc, \
                         patch.object(windows_audit, "collect_sections", return_value={"sections": {}}) as collect_facts:
                        outcome, report, _ = managed_inventory.collect_host(windows_target, authorized.profiles("windows"), networks)
                    self.assertEqual(outcome["transport"], "winrm")
                    self.assertIn("audit", report)
                    use_winrm.assert_called_once_with(authorized.windows, windows_target, workgroup=True)
                    collect_facts.assert_called_once()
                    skip_rpc.assert_not_called()
                    changed = hosts + b"10.42.0.15,unapproved\n"
                    self.assertEqual(admin.post(inventory, data=upload, files={"inventory": ("nodes.csv", changed)}).status_code, 303)
                    self.assertNotIn(rpc_group.id, managed_inventory.groups_for(project_id))
                    self.assertEqual(admin.post(tasks + f"/{rpc_id}/start", data={"csrf": csrf}).status_code, 409)
            self.assertEqual(admin.post(users, data=creation).status_code, 303)
            self.assertEqual(admin.post(users, data=creation).status_code, 409)
            self.assertIn("Ожидает смены пароля", admin.get(users + "?q=" + target).text)
            with connect() as db:
                account_id = db.execute("SELECT id FROM users WHERE username = %s", (target,)).fetchone()["id"]
            user_login = {"username": target, "password": initial}
            self.assertEqual(employee.post("/login", data=user_login).headers["location"], "/account")
            self.assertEqual(employee.get("/api/v1/projects").status_code, 403)
            account = employee.get("/account")
            setup_csrf = re.search(r'name="csrf" value="([^"]+)"', account.text)[1]
            self.assertEqual(employee.post("/account/password", data={"csrf": setup_csrf, "current": initial,
                                                                       "new": changed, "confirmation": changed}).status_code, 303)
            self.assertEqual(employee.post("/login", data=user_login).status_code, 401)
            self.assertEqual(employee.post("/login", data={**user_login, "password": changed}).status_code, 303)
            self.assertEqual(employee.get(users).status_code, 403)
            self.assertEqual(employee.post("/projects", data={"csrf": csrf, "name": "Denied"}).status_code, 403)
            with patch.dict(os.environ, {"AUDIT_SHARED_PROJECTS": "1"}):
                shared = next(p for p in employee.get("/api/v1/projects").json() if p["name"] == "Web Settings Project")
                self.assertEqual(shared["role"], "observer")
                self.assertEqual(employee.get(created_project.headers["location"]).status_code, 200)
                employee_csrf = employee.get("/api/v1/session").json()["csrf"]
                assets = f"/api/v1/projects/{shared['id']}/assets"
                self.assertEqual(employee.post(assets, headers={"X-CSRF-Token": employee_csrf},
                                               json={"label": "Read-only project"}).status_code, 403)
            block = {"csrf": csrf, "username": target + "-renamed", "role": "user", "enabled": "false"}
            self.assertEqual(admin.post(f"{users}/{account_id}", data=block).status_code, 303)
            self.assertEqual(employee.get("/account").status_code, 401)
            self.assertIn("Заблокирован", admin.get(users + "?q=" + block["username"]).text)

    def test_https_session_uses_host_cookie_and_protects_response(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        name, password = "tls-security-test", secrets.token_urlsafe(24)
        with connect() as db:
            db.execute("INSERT INTO users(username, password_hash) VALUES (%s, %s)",
                       (name, auth.make_password(password)))
        with TestClient(application, base_url="https://localhost", follow_redirects=False,
                        client=("127.0.0.17", 5555)) as browser:
            signed_in = browser.post("/login", data={"username": name, "password": password})
            self.assertEqual(signed_in.status_code, 303)
            cookie = signed_in.headers["set-cookie"]
            for part in (auth.SECURE_COOKIE, "Secure", "HttpOnly", "SameSite=strict", "Path=/"):
                self.assertIn(part, cookie)
            self.assertNotIn("Domain=", cookie)
            self.assertEqual(signed_in.headers["x-frame-options"], "DENY")
            self.assertEqual(signed_in.headers["cache-control"], "no-store")
            csrf = browser.get("/api/v1/session").json()["csrf"]
            self.assertEqual(browser.get("/openapi.json").status_code, 404)
            token = browser.cookies[auth.SECURE_COOKIE]
            browser.cookies.clear()
            browser.cookies.set(auth.COOKIE, token)
            self.assertEqual(browser.get("/api/v1/session").status_code, 401)
            browser.cookies.set(auth.SECURE_COOKIE, token)
            self.assertEqual(browser.post("/logout", data={"csrf": csrf}).status_code, 303)
            self.assertEqual(browser.get("/api/v1/session").status_code, 401)
            oversized = browser.post("/login", content=b"", headers={"Content-Length": str(256 * 1024 + 1)})
            self.assertEqual(oversized.status_code, 413)
            bundle = browser.post(f"/projects/{self.project}/network/consolidation/import", content=b"")
            self.assertEqual(bundle.status_code, 401)

    def test_postgresql_runtime_role_preserves_application_dml_and_denies_ddl(self):
        name, password = "audit_qa_" + secrets.token_hex(8), secrets.token_urlsafe(32)
        with connect() as db:
            provision_runtime(db, password, username=name)
            provision_runtime(db, password, username=name)

        def remove_role():
            with connect() as db:
                db.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(name)))
                db.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))

        self.addCleanup(remove_role)
        dsn = make_conninfo(os.environ["AUDIT_DATABASE_URL"], user=name, password=password)
        with psycopg.connect(dsn) as db:
            self.assertTrue(db.execute("SELECT name FROM catalog_sources LIMIT 1").fetchone())
            db.execute("INSERT INTO audit_events(event) VALUES ('qa_runtime')")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute("CREATE TABLE public.qa_runtime_ddl (test integer)")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute("DELETE FROM audit_events WHERE event = 'qa_runtime'")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute("UPDATE schema_migrations SET sha256 = sha256")

    def test_required_inventory_protection_rejects_missing_key(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        with patch.dict(os.environ, {snapshot_storage.REQUIRED_SETTING: "1", snapshot_storage.KEY_SETTING: ""}), \
             TestClient(application, base_url="http://localhost") as browser:
            self.assertEqual(browser.get("/readyz").status_code, 503)
            with self.assertRaises(CatalogError):
                snapshot_storage.load_key()

    def test_account_session_revocation_idle_timeout_and_blocking(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        username = "account-security-test"
        password = "audit-test-new-" + secrets.token_hex(8)
        with connect() as db:
            db.execute("INSERT INTO users(username, password_hash) VALUES (%s, %s)",
                       (username, auth.make_password(self.password)))
        settings = {"base_url": "http://localhost", "follow_redirects": False, "client": ("127.0.0.12", 5555)}
        with TestClient(application, **settings) as first, TestClient(application, **settings) as second:
            data = {"username": username, "password": self.password}
            self.assertEqual(first.post("/login", data=data).status_code, 303)
            self.assertEqual(second.post("/login", data=data).status_code, 303)
            self.assertIn("Активные сеансы: <strong>2</strong>", first.get("/account").text)
            csrf = first.get("/api/v1/session").json()["csrf"]
            transfer = {"csrf": csrf, "current": self.password, "new": password, "confirmation": password}
            self.assertEqual(first.post("/account/password", data={**transfer, "csrf": "invalid"}).status_code, 403)
            short = "Too short here"
            self.assertEqual(first.post("/account/password", data={**transfer, "new": short,
                                                                 "confirmation": short}).status_code, 422)
            blocklist = Path(self.logs.name) / "qa-password-blocklist.txt"
            blocklist.write_text(password + "\n", encoding="utf-8")
            with patch.dict(os.environ, {"AUDIT_PASSWORD_BLOCKLIST_FILE": str(blocklist)}):
                self.assertEqual(first.post("/account/password", data=transfer).status_code, 422)
            self.assertEqual(first.post("/account/password", data=transfer).status_code, 303)
            self.assertEqual(second.get("/account").status_code, 401)
            self.assertEqual(first.post("/login", data=data).status_code, 401)
            self.assertEqual(first.post("/login", data={**data, "password": password}).status_code, 303)
            cookie = first.cookies[auth.COOKIE]
            with connect() as db:
                db.execute("UPDATE sessions SET last_seen_at = now() - interval '5 minutes 1 second' WHERE token_hash = %s",
                           (auth.sha256(cookie.encode()),))
            self.assertEqual(first.get("/account").status_code, 401)
            self.assertEqual(first.post("/login", data={**data, "password": password}).status_code, 303)
            csrf = first.get("/api/v1/session").json()["csrf"]
            self.assertEqual(first.post("/account/sessions", data={"csrf": csrf}).status_code, 303)
            self.assertEqual(first.get("/account").status_code, 401)
            self.assertEqual(first.post("/login", data={**data, "password": password}).status_code, 303)
            self.assertIn("Неудачная попытка входа", first.get("/account").text)
            auth.set_account_disabled(username, True)
            self.assertEqual(first.get("/account").status_code, 401)
            self.assertEqual(first.post("/login", data={**data, "password": password}).status_code, 401)
            auth.set_account_disabled(username, False)
            self.assertEqual(first.post("/login", data={**data, "password": password}).status_code, 303)
            account_events = {event["event"] for event in auth.security_events(200) if event["username"] == username}
            self.assertTrue({"password_changed", "login_failed", "sessions_revoked",
                             "account_disabled", "account_enabled"} <= account_events)

    def test_configurable_session_timeout_and_browser_activity(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        def set_last_seen(client, seconds):
            cookie = client.cookies[auth.COOKIE]
            with connect() as db:
                return db.execute("""
                    UPDATE sessions SET last_seen_at = now() - make_interval(secs => %s)
                    WHERE token_hash = %s RETURNING last_seen_at
                """, (seconds, auth.sha256(cookie.encode()))).fetchone()["last_seen_at"]

        username = "session-policy-admin"
        with connect() as db:
            admin_id = db.execute("INSERT INTO users(username, password_hash, server_admin) VALUES (%s, %s, true) RETURNING id",
                                  (username, auth.make_password(self.password))).fetchone()["id"]

        def reset_policy():
            with connect() as db:
                auth.set_idle_minutes(db, admin_id, 5)

        self.addCleanup(reset_policy)
        settings = {"base_url": "http://localhost", "follow_redirects": False, "client": ("127.0.0.19", 5555)}
        with TestClient(application, **settings) as admin, TestClient(application, **settings) as reader:
            for browser, name in ((admin, username), (reader, "reader")):
                self.assertEqual(browser.post("/login", data={"username": name, "password": self.password}).status_code, 303)
            csrf = admin.get("/api/v1/session").json()["csrf"]
            reader_csrf = reader.get("/api/v1/session").json()["csrf"]
            settings_page = admin.get("/settings/security")
            self.assertIn('value="5" aria-describedby="idle-minutes-help"', settings_page.text)
            self.assertIn("/static/session.js", settings_page.text)
            self.assertIn("connect-src 'self'", settings_page.headers["content-security-policy"])
            update = "/settings/security/session-timeout"
            self.assertEqual(reader.post(update, data={"minutes": 6, "csrf": reader_csrf}).status_code, 403)
            self.assertEqual(admin.post(update, data={"minutes": 6, "csrf": "invalid"}).status_code, 403)
            self.assertEqual(admin.post(update, data={"minutes": 0, "csrf": csrf}).status_code, 422)
            self.assertEqual(admin.post(update, data={"minutes": 481, "csrf": csrf}).status_code, 422)

            activity = "/session/activity"
            headers = {"X-CSRF-Token": reader_csrf}
            seen = set_last_seen(reader, 285)
            self.assertEqual(reader.get(activity).status_code, 403)
            self.assertEqual(reader.post(activity, data={"csrf": "invalid"}).status_code, 403)
            status = reader.get(activity, headers=headers)
            self.assertEqual(status.status_code, 200)
            self.assertLessEqual(status.json()["seconds_left"], 15)
            with connect() as db:
                current = db.execute("SELECT last_seen_at FROM sessions WHERE csrf = %s", (reader_csrf,)).fetchone()
                self.assertEqual(current["last_seen_at"], seen)
            self.assertGreater(reader.post(activity, data={"csrf": reader_csrf}).json()["seconds_left"], 299)

            set_last_seen(reader, 301)
            self.assertEqual(reader.get(activity, headers=headers).status_code, 401)
            longer = admin.post(update, data={"minutes": 10, "csrf": csrf})
            self.assertEqual(longer.status_code, 303)
            self.assertIn('value="10" aria-describedby="idle-minutes-help"', admin.get(longer.headers["location"]).text)
            self.assertEqual(reader.post(activity, data={"csrf": reader_csrf}).status_code, 401)
            self.assertIn("Сеанс завершён. Войдите снова.", reader.get("/?session=expired").text)
            self.assertEqual(reader.post("/login", data={"username": "reader", "password": self.password}).status_code, 303)
            reader_csrf = reader.get("/api/v1/session").json()["csrf"]
            set_last_seen(reader, 70)
            self.assertEqual(admin.post(update, data={"minutes": 1, "csrf": csrf}).status_code, 303)
            self.assertEqual(reader.get(activity, headers={"X-CSRF-Token": reader_csrf}).status_code, 401)

    def test_browser_login_preserves_same_origin(self):
        with httpx.Client(base_url=self.base, trust_env=False) as browser:
            direct = browser.get("/login")
            self.assertEqual((direct.status_code, direct.headers["location"]), (303, "/"))
            form = browser.get("/")
            self.assertEqual(form.headers["referrer-policy"], "same-origin")
            self.assertNotIn('class="workspace"', form.text)
            self.assertIn("/static/login.js", form.text)
            self.assertIn("script-src 'self' 'wasm-unsafe-eval'", form.headers["content-security-policy"])
            data = {"username": "owner", "password": self.password}
            for origin in ("null", "http://different-site.invalid"):
                rejected = browser.post("/login", data=data, headers={"Origin": origin, "Accept": "application/json"})
                self.assertEqual(rejected.status_code, 403)
            same_origin = {"Origin": self.base, "Sec-Fetch-Site": "same-origin"}
            enhanced = {**same_origin, "Accept": "application/json"}
            rejected = browser.post("/login", data={**data, "password": "wrong"}, headers=enhanced)
            self.assertEqual(rejected.status_code, 401)
            self.assertEqual(rejected.json(), {"detail": "Неверные данные входа"})
            self.assertNotIn(auth.COOKIE, browser.cookies)
            accepted = browser.post("/login", data=data, headers=same_origin)
            self.assertEqual(accepted.status_code, 303)
            self.assertEqual(accepted.headers["location"], "/welcome")
            accepted = browser.post("/login", data=data, headers=enhanced)
            self.assertEqual(accepted.status_code, 200)
            self.assertEqual(accepted.json(), {"location": "/welcome"})
            self.assertIn("HttpOnly", accepted.headers["set-cookie"])
            welcome = browser.get("/welcome")
            self.assertIn("Любая клавиша", welcome.text)
            self.assertIn('id="available-projects"', welcome.text)
            self.assertIn("script-src 'self'", welcome.headers["content-security-policy"])
            home = browser.get("/")
            self.assertEqual(home.headers["referrer-policy"], "same-origin")
            self.assertIn('class="workspace"', home.text)
            self.assertIn("Последние обследования", home.text)
            self.assertIn("/static/portal-depth.js", home.text)
            self.assertIn("script-src 'self' 'wasm-unsafe-eval'", home.headers["content-security-policy"])
            self.assertIn("connect-src 'self'", home.headers["content-security-policy"])
            self.assertIn("font-src 'self'", home.headers["content-security-policy"])
            engine = browser.get("/static/supernova.wasm")
            self.assertEqual(engine.status_code, 200)
            self.assertTrue(engine.content.startswith(b"\0asm"))

    def test_coverage_inventory_settings_and_collector_signature(self):
        project = add_project("Изолированная проверка покрытия", "owner")
        grant_role(project, "reader", "observer")
        root = f"/projects/{project}/network"
        page = root + "/coverage"
        pull = root + "/node-reports/pull"
        settings = {"csrf": self.csrf, "scope": "192.0.2.170–192.0.2.173", "observation_hours": 12,
                    "inventory_hours": 24, "audit_hours": 48, "signed_only": "true"}
        self.assertEqual(self.client.post(page + "/settings", data=settings).status_code, 303)
        self.assertEqual(self.client.post(page + "/settings", data={**settings, "scope": "invalid"}).status_code, 422)
        for kind, content in (
            ("ad", b"IPv4Address,DNSHostName,OperatingSystem\n192.0.2.170,ad-host,Windows\n,without-ip,Windows\n"),
            ("dhcp", b"IPAddress;HostName\n192.0.2.171;lease-host\n"),
            ("cmdb", b"ip,hostname\n192.0.2.172,managed-host\n198.51.100.55,other-zone\n"),
        ):
            saved = self.client.post(page + "/inventory", data={"csrf": self.csrf, "kind": kind, "name": kind + "-site"},
                                     files={"inventory": ("inv.csv", content)})
            self.assertEqual(saved.status_code, 303, saved.text)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.post(page + "/settings", data={**settings, "csrf": csrf}).status_code, 403)
            isolated = reader.get(f"/projects/{self.other}/network/coverage")
            self.assertEqual(isolated.status_code, 404)
        before = self.client.get(page)
        self.assertEqual(before.status_code, 200, before.text)
        self.assertIn("192.0.2.170", before.text)
        self.assertIn("192.0.2.172", before.text)
        self.assertNotIn("198.51.100.55", before.text)
        self.assertIn("пропущено строк без IP 1", before.text)
        self.assertIn("192.0.2.170–192.0.2.173", before.text)
        self.assertIn("198.51.100.55", self.client.get(page, params={"scope": "198.51.100.55"}).text)
        topology_page = self.client.get(root + "/topology")
        self.assertEqual(topology_page.status_code, 200)
        self.assertIn("ad-host", topology_page.text)
        self.assertIn("lease-host", topology_page.text)
        self.assertIn("other-zone", topology_page.text)
        self.assertIn("Реестры узлов", topology_page.text)
        self.assertIn("<dt>Связи</dt><dd>0</dd>", topology_page.text)
        with connect() as db:
            db.execute("""
                UPDATE network_inventory_feeds SET imported_at = now() - interval '25 hours'
                WHERE project_id = %s AND kind = 'dhcp'
            """, (project,))
        stale = self.client.get(page, params={"scope": "192.0.2.171", "status": "stale"})
        self.assertEqual(stale.status_code, 200, stale.text)
        self.assertIn(">Данные устарели</span>", stale.text)
        self.assertIn("lease-host", stale.text)

        folder = Path(self.logs.name) / "coverage-signed"
        folder.mkdir()
        key_path = folder / "collector.pem"
        key = export_signature.create_key(key_path, "Коллектор офиса")
        prepared = folder / "test.xml"
        stamp = datetime.now(timezone.utc).isoformat()
        prepared.write_text(f'''
          <oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5"
                        xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5">
            <generator><c:timestamp>{stamp}</c:timestamp></generator>
            <results><system><definitions>
              <definition definition_id="oval:example:def:1" version="1" class="vulnerability" result="false"/>
              <definition definition_id="oval:example:def:2" version="1" class="vulnerability" result="true"/>
              <definition definition_id="oval:example:def:3" version="1" class="vulnerability" result="unknown"/>
              <definition definition_id="oval:example:def:4" version="1" class="compliance" result="true"/>
            </definitions></system></results>
          </oval_results>''', encoding="utf-8")
        report_path, = fleet_publish.publish(prepared, folder, "windows", "oval-results", address="192.0.2.170",
                                             signing_key=key_path, project=project, source_id="signed-office")
        fleet_publish.publish(prepared, folder, "linux", "oval-results", address="192.0.2.173",
                              signing_key=key_path, project=project, source_id="signed-office")
        self.node_manifest.write_text(json.dumps({"collections": [
            {"project_id": str(project), "id": "signed-office", "name": "Подписанные отчёты офиса",
             "path": str(folder), "collector_keys": [key.model_dump()]}
        ]}), encoding="utf-8")
        self.addCleanup(self.node_manifest.write_text, '{"sources":[]}', encoding="utf-8")
        tasks = f"/projects/{project}/tasks"
        saved = self.client.post(tasks, data={"csrf": self.csrf, "name": "Две платформы",
                                 "mode": "pipeline", "scope": "192.0.2.170-192.0.2.173", "parallelism": 1})
        self.assertEqual(saved.status_code, 303)
        with connect() as db:
            task_id = db.execute("SELECT id FROM project_tasks WHERE project_id = %s", (project,)).fetchone()["id"]
        run = self.client.post(f"{tasks}/{task_id}/start", data={"csrf": self.csrf})
        self.assertEqual(run.status_code, 303)
        with patch.dict(os.environ, {"AUDIT_NODE_SOURCES_FILE": str(self.node_manifest)}):
            self.assertTrue(server_jobs.process_next())
        with connect() as db:
            operation = db.execute("SELECT id, result FROM server_operations WHERE task_id = %s",
                                   (task_id,)).fetchone()
            outcome = operation["result"]
            self.assertEqual(outcome["received"], 2)
            self.assertEqual({item["asset"] for item in outcome["outcomes"]}, {"192.0.2.170", "192.0.2.173"})
            self.assertEqual(outcome["stages"]["accepted_from_collector"], 2)
            self.assertEqual(outcome["stages"]["evaluated"], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM project_task_receipts WHERE operation_id = %s",
                                        (operation["id"],)).fetchone()["count"], 2)
        report_url = f'{tasks}/reports/{operation["id"]}'
        self.assertEqual(fromstring(self.client.get(report_url, params={"format": "xml"}).content).tag,
                         "auditledger_task_report")
        self.assertTrue(self.client.get(report_url, params={"format": "pdf"}).content.startswith(b"%PDF"))
        self.assertIn("Оценено сервером", self.client.get(report_url).text)
        self.assertEqual(self.client.get(f'/projects/{self.project}/tasks/reports/{operation["id"]}').status_code, 404)
        self.check_report_exchange(project, report_url)
        with patch.dict(os.environ, {"AUDIT_NODE_SOURCES_FILE": str(self.node_manifest)}):
            from auditledger import node_sources
            from auditledger.app import collect_node_reports

            sources, _ = node_sources.discover_for(project)
            with connect() as db:
                actor = db.execute("SELECT id FROM users WHERE username = 'owner'").fetchone()
            with self.assertRaisesRegex(CatalogError, "запуск уже завершён"):
                collect_node_reports(project, actor, sources, operation_id=operation["id"])
        reading = {"csrf": self.csrf, "scope": "192.0.2.170"}
        first = self.client.post(pull, data=reading)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertIn("Открыть отчёт", first.text)
        signed = self.client.get(page, params={"status": "partial"}).text
        self.assertIn("Проверка неполная", signed)
        self.assertIn("Коллектор офиса", signed)
        self.assertIn("Последний отчёт", signed)
        self.assertNotIn("managed-host", signed)
        report_path.write_bytes(report_path.read_bytes() + b" ")
        rejected = self.client.post(pull, data=reading)
        self.assertIn("Подпись относится к другому файлу", rejected.text)
        after = self.client.get(page, params={"status": "error"}).text
        self.assertIn("Последний отчёт", after)
        self.assertIn("Подпись относится к другому файлу", after)
        with connect() as db:
            stored = db.execute("SELECT collector_evidence FROM oval_reports WHERE project_id = %s AND asset = %s",
                                (project, "192.0.2.170")).fetchall()
            self.assertEqual(len(stored), 1)
            self.assertEqual(stored[0]["collector_evidence"]["name"], "Коллектор офиса")

    def test_managed_service_only_task_reads_configured_targets_inside_scope(self):
        project = add_project("Тест сетевых сервисов", "owner")
        prior = self.managed_manifest.read_bytes()
        self.addCleanup(self.managed_manifest.write_bytes, prior)
        self.managed_manifest.write_text(json.dumps({"groups": [{
            "id": "services", "project_id": str(project), "name": "Сетевые сервисы",
            "networks": ["192.0.2.0/24"], "services": [
                {"kind": "odbc", "asset": "192.0.2.5", "dsn": "Audit DB"},
                {"kind": "telnet", "asset": "192.0.2.8"},
            ],
        }]}), encoding="utf-8")
        base = f"/projects/{project}/tasks"
        form = {"name": "Метаданные", "mode": "managed_inventory", "inventory_group": "services",
                "scope": "192.0.2.5", "csrf": self.csrf}
        self.assertEqual(self.client.post(base, data=form).status_code, 303)
        with connect() as db:
            task = db.execute("SELECT id FROM project_tasks WHERE project_id = %s", (project,)).fetchone()["id"]
        submitted = self.client.post(f"{base}/{task}/start", data={"csrf": self.csrf})
        with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": str(self.managed_manifest)}), \
             patch.object(managed_services, "read", return_value={"product": "Example DB", "version": "12.1"}) as read, \
             patch.object(managed_inventory, "discover") as dns:
            self.assertTrue(server_jobs.process_next())
            self.assertEqual(len(read.call_args_list), 1)
            self.assertEqual(read.call_args.args[1].dsn, "Audit DB")
            dns.assert_not_called()
        self.assertIn("Example DB", self.client.get(submitted.headers["location"]).text)
        with connect() as db:
            operation = db.execute("SELECT id, status FROM server_operations WHERE task_id = %s", (task,)).fetchone()
        self.assertEqual(operation["status"], "completed")
        report = f"{base}/reports/{operation['id']}"
        self.assertIn("Example DB", self.client.get(report, params={"format": "xml"}).text)
        self.assertIn("Example DB", self.client.get(report, params={"format": "html"}).text)
        self.assertTrue(self.client.get(report, params={"format": "pdf"}).content.startswith(b"%PDF-"))

    def test_managed_inventory_discovers_windows_and_linux_with_one_task(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        project = add_project("Управляемый сегмент", "owner")
        folder = Path(self.logs.name)
        manifest = {"groups": [{
            "id": "office", "project_id": str(project), "name": "Офисные узлы",
            "networks": ["192.0.2.0/24"],
            "windows": {"transport": "winrm", "username": "CORP\\AuditLedger", "dns_suffixes": ["corp.example"],
                        "password_file": str(folder / "secret")},
            "linux": {"transport": "ssh", "username": "auditledger", "dns_suffixes": ["corp.example"],
                      "identity_file": str(folder / "identity"), "known_hosts": str(folder / "known_hosts")},
        }]}
        self.managed_manifest.write_text(json.dumps(manifest), encoding="utf-8")
        self.addCleanup(self.managed_manifest.write_text, '{"groups":[]}', encoding="utf-8")
        tasks = f"/projects/{project}/tasks"
        params = {"mode": "managed_inventory", "name": "Инвентаризация офиса", "csrf": self.csrf,
                  "scope": "192.0.2.1-192.0.2.5", "inventory_group": "office", "parallelism": "2"}
        self.assertIn("Офисные узлы", self.client.get(tasks).text)
        forbidden = self.client.post(tasks, data={**params, "scope": "198.51.100.1"})
        self.assertEqual(forbidden.status_code, 422)
        self.assertIn("разрешённых", forbidden.text)
        self.assertEqual(self.client.post(tasks, data=params).status_code, 303)
        with connect() as db:
            task = db.execute("SELECT id, next_at FROM project_tasks WHERE project_id = %s", (project,)).fetchone()
        with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": str(self.managed_manifest)}):
            page = self.client.post(f"{tasks}/{task['id']}/start", data={"csrf": self.csrf})
            self.client.post(f"{tasks}/{task['id']}/start", data={"csrf": self.csrf})
        self.assertEqual(page.status_code, 303)
        managed_hosts = [
            {"asset": "192.0.2.1", "hostname": "win.corp.example", "addresses": ["192.0.2.1"]},
            {"asset": "192.0.2.2", "hostname": "linux.corp.example", "addresses": ["192.0.2.2", "192.0.2.3"]},
            {"asset": "192.0.2.3", "hostname": "linux.corp.example", "addresses": ["192.0.2.2", "192.0.2.3"]},
            {"asset": "192.0.2.4", "hostname": "denied.corp.example", "addresses": ["192.0.2.4"]},
        ]
        discovered = lambda: dict(range_size=5, checked=5, scheduled=5, hosts=managed_hosts)
        windows = json.dumps({"platform": "windows", "host": "WIN", "os": "Windows 10", "role": "workstation",
                              "release": "10.0.19045", "build": "19045", "architecture": "64-bit",
                              "software": [{"name": "Example application", "version": "1.2"}], "updates": ["KB1234"]})
        linux = b"host\tlinux\nos\tLinux\nrelease\t6.1\nmanager\tdpkg\npkg\tbase-files\t12.4\tamd64\n"

        def winrm(profile, node):
            if node["asset"].endswith(".1"):
                running = self.client.get(f"{tasks}?operation=" + str(active_test_operation()))
                self.assertIn("Идёт сбор инвентаризации", running.text)
                return "collected", windows.encode()
            return "unavailable", None

        def active_test_operation():
            with connect() as db:
                return db.execute("SELECT id FROM server_operations WHERE task_id = %s AND status = 'running'",
                                  (task["id"],)).fetchone()["id"]

        def ssh(profile, node, platform):
            self.assertEqual(platform, "linux")
            return ("collected", linux) if node["asset"].endswith(".2") else ("denied", None)

        with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": str(self.managed_manifest)}), \
             patch.object(managed_inventory, "discover", side_effect=lambda *args: discovered()), \
             patch.object(managed_inventory, "collector_address", return_value="192.0.2.5"), \
             patch.object(managed_collectors, "read_winrm", side_effect=winrm) as windows_calls, \
             patch.object(managed_collectors, "read_ssh", side_effect=ssh) as linux_calls:
            self.assertTrue(server_jobs.process_next())
            self.assertEqual((windows_calls.call_count, linux_calls.call_count), (3, 2))
        with connect() as db:
            operations = db.execute("SELECT id, result, status FROM server_operations WHERE task_id = %s",
                                    (task["id"],)).fetchall()
        self.assertEqual(len(operations), 1)
        completed = operations[0]
        self.assertEqual(completed["status"], "completed")
        result = completed["result"]["managed_inventory"]
        self.assertEqual((result["checked"], result["discovered"], result["received"]), (5, 3, 2))
        self.assertEqual([row["status"] for row in result["outcomes"]], ["complete", "complete", "denied"])
        report_id = result["outcomes"][0]["report"]
        endpoint = f"/projects/{project}/network/managed-inventory"
        data = self.client.get(f"{endpoint}/{report_id}/download").json()
        self.assertEqual((data["identity"], data["report"]["updates"]), ("CORP\\AuditLedger", ["KB1234"]))
        self.assertIn("Example application", self.client.get(endpoint, params={"report": report_id}).text)
        topology_page = self.client.get(f"/projects/{project}/network/topology")
        self.assertEqual(topology_page.status_code, 200)
        self.assertIn("linux.corp.example", topology_page.text)
        self.assertIn("denied.corp.example", topology_page.text)
        self.assertIn("<dt>Узлы</dt><dd>4</dd>", topology_page.text)
        self.assertIn("<dt>Связи</dt><dd>2</dd>", topology_page.text)
        self.assertIn("192.0.2.5 → 192.0.2.1", topology_page.text)
        self.assertIn("Открыть топологию сети", self.client.get(page.headers["location"]).text)
        self.assertIn("Доступ отклонён", self.client.get(page.headers["location"]).text)
        self.assertEqual(self.client.get(endpoint.replace(str(project), str(self.other)), params={"report": report_id}).status_code, 404)
        export = f"{tasks}/reports/{completed['id']}"
        summary = self.client.get(export)
        self.assertEqual(summary.status_code, 200)
        self.assertIn("application/pdf", self.client.get(export, params={"format": "pdf"}).headers["content-type"])
        for label in ("win.corp.example", "linux.corp.example", "Доступ отклонён", "Без оценки"):
            self.assertIn(label, summary.text)
        self.assertEqual(self.client.get(export.replace(str(project), str(self.other))).status_code, 404)
        storage_key = folder / "managed-snapshots.key"
        snapshot_storage.create_key(storage_key)
        encryption = {snapshot_storage.KEY_SETTING: str(storage_key), snapshot_storage.REQUIRED_SETTING: "1"}
        with patch.dict(os.environ, encryption), TestClient(application, base_url=self.base,
                                                           cookies=self.client.cookies,
                                                           client=("127.0.0.1", 50000)) as configured:
            self.assertEqual(configured.get(f"{endpoint}/{report_id}/download").status_code, 409)
            self.assertGreaterEqual(snapshot_storage.protect_existing(), 2)
            self.assertEqual(snapshot_storage.protect_existing(), 0)
            self.assertEqual(configured.get(f"{endpoint}/{report_id}/download").json(), data)
            self.assertEqual(configured.get(export).status_code, 200)
        self.assertEqual(self.client.get(f"{endpoint}/{report_id}/download").status_code, 409)
        with connect() as db:
            stored = db.execute("SELECT report FROM managed_inventory_snapshots WHERE id = %s", (report_id,)).fetchone()["report"]
        self.assertEqual(stored[snapshot_storage.MARKER], snapshot_storage.SCHEME)
        self.assertNotIn("software", stored)
        with connect() as db:
            db.execute("UPDATE managed_inventory_snapshots SET report = '{}' WHERE id = %s", (report_id,))
        self.assertEqual(self.client.get(f"{endpoint}/{report_id}/download").status_code, 409)
        self.assertEqual(self.client.get(export).status_code, 409)
        # An active job entering a blackout keeps prior results and opens no new sessions.
        with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": str(self.managed_manifest), **encryption}), \
             patch.object(managed_inventory, "discover", side_effect=lambda *args: discovered()), \
             patch.object(managed_inventory, "check_job", side_effect=[True, True, False, False]), \
             patch.object(managed_collectors, "read_winrm", side_effect=winrm) as windows_calls, \
             patch.object(managed_collectors, "read_ssh", side_effect=ssh) as linux_calls:
            self.client.post(f"{tasks}/{task['id']}/start", data={"csrf": self.csrf})
            self.assertTrue(server_jobs.process_next())
            self.assertEqual((windows_calls.call_count, linux_calls.call_count), (2, 1))
        with connect() as db:
            closed_run = db.execute("""SELECT id, result FROM server_operations WHERE task_id = %s
                ORDER BY created_at DESC, id DESC LIMIT 1""", (task["id"],)).fetchone()
            sealed = db.execute("SELECT report->>'_at_rest' AS storage FROM managed_inventory_snapshots WHERE operation_id = %s",
                                (closed_run["id"],)).fetchall()
        self.assertEqual([row["storage"] for row in sealed], [snapshot_storage.SCHEME] * 2)
        last = closed_run["result"]["managed_inventory"]
        self.assertTrue(last["window_closed"])
        self.assertEqual(last["received"], 2)
        with patch.dict(os.environ, encryption), TestClient(application, base_url=self.base,
                                                           cookies=self.client.cookies,
                                                           client=("127.0.0.1", 50000)) as configured:
            closed = configured.get(f"{tasks}/reports/{closed_run['id']}")
        self.assertIn("Сбор не начат", closed.text)
        with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": str(self.managed_manifest)}), \
             patch.object(managed_inventory, "discover") as lookup:
            self.client.post(f"{tasks}/{task['id']}/start", data={"csrf": self.csrf})
            manifest["groups"][0]["name"] = "Изменённая группа"
            self.managed_manifest.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertTrue(server_jobs.process_next())
            lookup.assert_not_called()
        with connect() as db:
            changed = db.execute("""SELECT status, error FROM server_operations WHERE task_id = %s
                ORDER BY created_at DESC, id DESC LIMIT 1""", (task["id"],)).fetchone()
        self.assertEqual(changed["status"], "failed")
        self.assertIn("изменились", changed["error"])

    def check_report_exchange(self, source_project, run_url):
        center = add_project("Центральный контур", "owner")
        grant_role(center, "reader", "observer")
        root = f"/projects/{center}/network"
        form = {"csrf": self.csrf, "name": "SIEM & оценка", "selection": "confirmed",
                "titles": "true", "references_enabled": "true", "policies": "true"}
        for project in (source_project, center):
            settings = f"/projects/{project}/network/siem-templates"
            self.assertEqual(self.client.post(settings, data=form).status_code, 303)
            self.assertIn("Подтверждённые уязвимости", self.client.get(settings).text)
        with connect() as db:
            ids = {row["project_id"]: row["id"] for row in db.execute("""
                SELECT project_id, id FROM project_siem_templates WHERE project_id IN (%s, %s)
            """, (source_project, center)).fetchall()}
        source_profile = ids[source_project]
        target_profile = ids[center]
        local_xml = self.client.get(run_url + "/siem", params={"template": source_profile})
        self.assertEqual(local_xml.status_code, 200, local_xml.text[:240])
        document = fromstring(local_xml.content)
        self.assertEqual(document.attrib["template"], form["name"])
        self.assertEqual([e.attrib["rule_id"] for e in document.findall(".//event")], ["oval:example:def:2"] * 2)
        self.assertEqual({n.attrib["platform"] for n in document.findall(".//node")}, {"windows", "linux"})
        self.assertEqual(self.client.get(run_url + "/siem", params={"template": target_profile}).status_code, 404)
        exported = self.client.get(run_url + "/package")
        self.assertEqual(exported.status_code, 200, exported.text[:240])
        envelope = consolidation.decode(exported.content)
        self.assertEqual(envelope.report.origin_project, source_project)
        endpoint = root + "/consolidation/import"

        def upload(data, client=None, csrf=None):
            return (client or self.client).post(endpoint, data={"csrf": csrf or self.csrf},
                                                files={"package": ("segment.json", data, "application/json")})

        self.assertIn("доверенный ключ", upload(exported.content).text)
        trusted = {"csrf": self.csrf, "origin_project": str(source_project), "label": "Изолированный офис",
                   "public_key": envelope.public_key, "enabled": "true"}
        origins = root + "/consolidation/origins"
        self.assertEqual(self.client.post(origins, data=trusted).status_code, 303)
        altered = json.loads(exported.content)
        altered["report"]["title"] = "Изменённый файл"
        bad = upload(json.dumps(altered).encode())
        self.assertEqual(bad.status_code, 422)
        self.assertIn("Подпись пакета не прошла проверку", bad.text)
        accepted = upload(exported.content)
        self.assertEqual(accepted.status_code, 303, accepted.text[:280])
        location = accepted.headers["location"]
        self.assertIn("Пакет принят", self.client.get(location).text)
        first = location.split("report=")[1].split("&")[0]
        # Large multipart bodies are allowed on the package endpoint, with no duplicate rows.
        duplicate = upload(exported.content + b" " * (300 * 1024))
        self.assertEqual(duplicate.status_code, 303)
        self.assertIn("imported=duplicate", duplicate.headers["location"])
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            token, _ = auth.login("reader", self.password, "192.0.2.67")
            reader.cookies.set(auth.COOKIE, token)
            self.assertIn("Изолированный офис", reader.get(location).text)
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(upload(exported.content, reader, csrf).status_code, 403)
            self.assertEqual(reader.post(root + "/siem-templates", data={**form, "csrf": csrf}).status_code, 403)
        key = export_signature.load_private_key(self.exchange_key)
        conflict = consolidation.encode(envelope.report.model_copy(update={"title": "Другая редакция"}), key)
        self.assertEqual(upload(conflict).status_code, 409)
        second_origin = uuid4()
        second_package = consolidation.encode(envelope.report.model_copy(update={"origin_project": second_origin}), key)
        self.assertEqual(self.client.post(origins, data={
            **trusted, "origin_project": str(second_origin), "label": "Другой сегмент",
        }).status_code, 303)
        second = upload(second_package).headers["location"].split("report=")[1].split("&")[0]
        self.assertNotEqual(first, second)
        xml_url = root + "/consolidation/siem"
        grouped = self.client.get(xml_url, params={"template": target_profile, "bundle": [first, second]})
        self.assertEqual(grouped.status_code, 200, grouped.text[:240])
        runs = fromstring(grouped.content).findall("run")
        self.assertEqual({item.attrib["origin_project"] for item in runs}, {str(source_project), str(second_origin)})
        self.assertEqual(len({event.attrib["id"] for run in runs for event in run.findall(".//event")}), 4)
        self.assertEqual(self.client.get(xml_url, params={"template": target_profile, "bundle": uuid4()}).status_code, 404)
        changed = self.client.post(f"{root}/siem-templates/{target_profile}", data={**form, "selection": "uncertain"})
        self.assertEqual(changed.status_code, 303)
        reexport = fromstring(self.client.get(xml_url, params={"template": target_profile, "bundle": first}).content)
        self.assertEqual({entry.attrib["status"] for entry in reexport.findall(".//event")}, {"unknown"})
        self.assertEqual(self.client.post(origins, data={**trusted, "enabled": "false"}).status_code, 303)
        self.assertEqual(upload(exported.content).status_code, 422)
        self.assertIn("Показатели проекта", self.client.get(f"/projects/{center}").text)
        self.assertEqual(self.client.get(f"/projects/{self.other}/network/consolidation").status_code, 404)

    def test_first_login_credentials_require_local_password_change(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        database = "audit_setup_" + secrets.token_hex(8)
        with psycopg.connect(self.admin_url, autocommit=True) as db:
            db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
        settings = {"base_url": "http://localhost", "follow_redirects": False}
        try:
            with patch.dict(os.environ, {"AUDIT_DATABASE_URL": make_conninfo(self.admin_url, dbname=database),
                                         "AUDIT_HTTP_ADDR": "127.0.0.1:8080"}):
                migrate()
                with TestClient(application, client=("127.0.0.1", 5500), **settings) as local, \
                        TestClient(application, client=("192.0.2.90", 5500), **settings) as remote:
                    credentials = {"username": "Admin", "password": "Admin"}
                    self.assertEqual(remote.post("/login", data=credentials).status_code, 401)
                    self.assertEqual(local.post("/login", data=credentials,
                                                headers={"X-Forwarded-Proto": "https"}).status_code, 401)
                    with connect() as db:
                        self.assertEqual(db.execute("SELECT count(*) AS total FROM users").fetchone()["total"], 0)
                    first = local.post("/login", data=credentials)
                    self.assertEqual((first.status_code, first.headers["location"]), (303, "/account"))
                    self.assertEqual(local.get("/api/v1/session").status_code, 403)
                    self.assertEqual(local.get("/").headers["location"], "/account")
                    self.assertEqual(remote.post("/login", data=credentials).status_code, 401)
                    remote.cookies.set(auth.COOKIE, local.cookies[auth.COOKIE])
                    self.assertEqual(remote.get("/account").status_code, 401)
                    page = local.get("/account")
                    self.assertIn("Смените начальный пароль", page.text)
                    csrf = re.search(r'name="csrf" value="([A-Za-z0-9_-]{43})"', page.text).group(1)
                    new = "audit-local-qa-" + secrets.token_urlsafe(12)
                    self.assertEqual(local.post("/account/password", data={
                        "csrf": csrf, "current": "Admin", "new": new, "confirmation": new,
                    }).status_code, 303)
                    self.assertEqual(local.get("/account").status_code, 401)
                    self.assertEqual(local.post("/login", data=credentials).status_code, 401)
                    response = local.post("/login", data={**credentials, "password": new})
                    self.assertEqual((response.status_code, response.headers["location"]), (303, "/welcome"))
                    self.assertEqual(local.get("/api/v1/session").status_code, 200)
        finally:
            with psycopg.connect(self.admin_url, autocommit=True) as db:
                db.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(database)))

    def test_managed_inventory_resumes_encrypted_file_progress_on_next_run(self):
        project = add_project("Продолжение проверки файлов", "owner")
        folder = Path(self.logs.name)
        self.managed_manifest.write_text(json.dumps({"groups": [{
            "id": "office", "project_id": str(project), "name": "Офисные узлы", "networks": ["192.0.2.0/24"],
            "windows": {"transport": "winrm", "username": "CORP\\AuditLedger", "dns_suffixes": ["corp.example"],
                        "password_file": str(folder / "secret")},
        }]}), encoding="utf-8")
        self.addCleanup(self.managed_manifest.write_text, '{"groups":[]}', encoding="utf-8")
        key = folder / "file-resume.key"
        snapshot_storage.create_key(key)
        paths = f"/projects/{project}/tasks"
        form = {"mode": "managed_inventory", "name": "Файловый обход", "csrf": self.csrf,
                "scope": "192.0.2.21-192.0.2.21", "inventory_group": "office", "parallelism": "1"}
        self.assertEqual(self.client.post(paths, data=form).status_code, 303)
        with connect() as db:
            task = db.execute("SELECT id FROM project_tasks WHERE project_id = %s", (project,)).fetchone()["id"]
        discovered = {"asset": "192.0.2.21", "hostname": "win.corp.example", "addresses": ["192.0.2.21"]}
        stamp = "a" * 64
        cursor = {"version": 1, "stamp": stamp, "root": 0, "frames": [{"path": "C:\\", "after": "mid.exe"}]}

        def winrm(profile, candidate):
            progress = candidate["file_walk_cursor"]
            if progress:
                self.assertEqual(progress, cursor)
            previous = not progress
            coverage = {source: {"status": "complete"} for source in managed_inventory.WINDOWS_SOURCES}
            coverage["files"].update(all_local_disks=True, roots=["C:\\"], files_seen=10,
                                     status="partial" if previous else "complete")
            name = "mid.exe" if previous else "next.exe"
            report = {"platform": "windows", "host": "WIN", "os": "Windows 10", "software_coverage": coverage,
                      "file_walk_progress": {"stamp": stamp, "resumed": bool(progress), "next": cursor if previous else None},
                      "software": [{"name": name, "version": "1", "source": "files", "reference": "C:\\" + name}]}
            return "collected", json.dumps(report).encode()

        with patch.dict(os.environ, {"AUDIT_MANAGED_INVENTORY_FILE": str(self.managed_manifest),
                                     snapshot_storage.KEY_SETTING: str(key), snapshot_storage.REQUIRED_SETTING: "1"}), \
             patch.object(managed_inventory, "discover", side_effect=lambda *args: {"checked": 1, "scheduled": 1,
                                                                                    "hosts": [discovered]}), \
             patch.object(managed_collectors, "read_winrm", side_effect=winrm) as reads, \
             patch.object(managed_inventory.windows_audit, "collect", return_value={"sections": {}}), \
             patch.object(managed_inventory, "assess_windows"):
            for _ in range(2):
                self.assertEqual(self.client.post(f"{paths}/{task}/start", data={"csrf": self.csrf}).status_code, 303)
                self.assertTrue(server_jobs.process_next())
            self.assertEqual(reads.call_count, 2)
            with connect() as db:
                snapshots = db.execute("""
                    SELECT project_id, operation_id, host(asset) AS asset, report, sha256
                    FROM managed_inventory_snapshots WHERE project_id = %s ORDER BY captured_at, id
                """, (project,)).fetchall()
            first, last = [snapshot_storage.open_snapshot(row)["report"] for row in snapshots]
        self.assertIn(snapshot_storage.MARKER, snapshots[0]["report"])
        self.assertEqual(first["file_walk"]["cursor"], cursor)
        self.assertIsNone(last["file_walk"]["cursor"])
        self.assertEqual(last["software_coverage"]["files"]["files_seen"], 20)
        self.assertFalse(last["software_coverage"]["files"]["continuation_pending"])
        findings = {row["name"]: row["evidence"][0] for row in last["software"]}
        self.assertEqual(set(findings), {"mid.exe", "next.exe"})
        self.assertTrue(findings["mid.exe"]["previous_pass"])
        self.assertNotIn("previous_pass", findings["next.exe"])

    def test_managed_reassessment_uses_saved_facts_and_keeps_history(self):
        from fastapi.testclient import TestClient
        from auditledger.app import application

        project = add_project("История оценки Windows", "owner")
        collection_project = add_project("Параллельный сбор Windows", "owner")
        grant_role(project, "reader", "observer")
        report = {"platform": "windows", "host": "DEMO", "os": "Windows 10", "architecture": "64-bit",
                  "audit": {"sections": {"build": {"status": "collected", "value": {"build": "19045"}}},
                            "findings": [], "ports": []},
                  "warnings": ["windows_cve_unavailable"], "updates": [],
                  "software": [{"kind": "application", "name": "Example Tool", "vendor": "Example Inc.",
                                "version": "2.1", "evidence": [{"source": "registry", "reference": "HKLM\\Example"}]}]}
        digest = sha256(canonical(report)).hexdigest()
        facts_time = datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc)
        key_file = Path(self.logs.name) / "reassessment-storage.key"
        snapshot_storage.create_key(key_file)
        config = {snapshot_storage.KEY_SETTING: str(key_file)}
        catalog_record = {"state": "PUBLISHED", "containers": [{"origin": "cna", "data": {
            "affected": [{"product": "Example Tool", "vendor": "Example Inc.", "platforms": ["Windows"],
                          "versions": [{"version": "1.0", "lessThan": "3.0", "status": "affected"}]}]}}]}
        with patch.dict(os.environ, config), connect() as db:
            actor = db.execute("SELECT id FROM users WHERE username = 'owner'").fetchone()["id"]
            collection_task = db.execute("""
                INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform,
                                          interval_minutes, inventory_group)
                VALUES (%s,%s,%s,'Долгий сбор','managed_inventory','windows',0,'office') RETURNING id
            """, (collection_project, actor, actor)).fetchone()["id"]
            open_window = {"timezone": "Asia/Irkutsk", "allow": [], "deny": []}
            collection_payload = {"mode": "managed_inventory", "window_policy": open_window}
            collection_run = server_jobs.enqueue(db, "task", actor, project_id=collection_project,
                                                 task_id=collection_task, payload=collection_payload)["id"]
            task = db.execute("""
                INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform,
                                          interval_minutes, inventory_group)
                VALUES (%s,%s,%s,'Сбор','managed_inventory','windows',0,'office') RETURNING id
            """, (project, actor, actor)).fetchone()["id"]
            operation = db.execute("""
                INSERT INTO server_operations(kind, project_id, task_id, requested_by, status)
                VALUES ('task',%s,%s,%s,'completed') RETURNING id
            """, (project, task, actor)).fetchone()["id"]
            protected = snapshot_storage.seal(
                {"project_id": project, "operation_id": operation, "asset": "192.0.2.15",
                 "report": report, "sha256": digest}, snapshot_storage.load_key())
            origin = db.execute("""
                INSERT INTO managed_inventory_snapshots(project_id, operation_id, asset, hostname, platform,
                    transport, identity, report, sha256, captured_at)
                VALUES (%s,%s,'192.0.2.15','demo.test','windows','winrm','AuditLedger',%s,%s,%s) RETURNING id
            """, (project, operation, Jsonb(protected), digest, facts_time)).fetchone()["id"]
            previous = db.execute("SELECT active_revision FROM catalog_sources WHERE name = 'cve'").fetchone()
            revision = db.execute("""
                INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage, record_count)
                VALUES ('cve',%s,'Ревизия для пересчёта','selection',1) RETURNING id
            """, (sha256(canonical(catalog_record)).hexdigest(),)).fetchone()["id"]
            db.execute("INSERT INTO catalog_documents VALUES (%s,'fixture.json','https://example.test/',%s,%s)",
                       (revision, b"{}", digest))
            db.execute("INSERT INTO catalog_records VALUES (%s,'CVE-2026-12345','cve',%s,'fixture.json',%s)",
                       (revision, Jsonb(catalog_record), digest))
            db.execute("UPDATE catalog_sources SET active_revision = %s WHERE name = 'cve'", (revision,))

        def restore_catalog():
            with connect() as db:
                db.execute("UPDATE catalog_sources SET active_revision = %s WHERE name = 'cve'",
                           (previous["active_revision"],))

        self.addCleanup(restore_catalog)
        base = f"/projects/{project}/network/managed-inventory"
        path = f"{base}/{origin}/reassess"
        with patch.dict(os.environ, config), TestClient(application, base_url=self.base, client=("127.0.0.1", 5500),
                cookies=self.client.cookies, follow_redirects=False) as admin, TestClient(
                application, base_url=self.base, follow_redirects=False) as reader:
            self.login(reader, "reader")
            reader_csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertNotIn("Пересчитать по текущим базам", reader.get(base, params={"report": origin}).text)
            self.assertEqual(reader.post(path, data={"csrf": reader_csrf}).status_code, 403)
            self.assertEqual(admin.post(path, data={"csrf": "invalid"}).status_code, 403)
            self.assertEqual(admin.post(path.replace(str(project), str(self.project)),
                                        data={"csrf": self.csrf}).status_code, 404)
            self.assertIn("Пересчитать по текущим базам", admin.get(base, params={"report": origin}).text)
            submitted = admin.post(path, data={"csrf": self.csrf})
            self.assertEqual(submitted.status_code, 303, submitted.text)
            self.assertEqual(admin.post(path, data={"csrf": self.csrf}).status_code, 409)
            started, release = Event(), Event()

            def slow_collection(operation, requesting_actor, _task):
                self.assertEqual(operation["id"], collection_run)
                with connect() as db:
                    self.assertTrue(managed_inventory.check_job(db, operation, requesting_actor))
                started.set()
                self.assertTrue(release.wait(20))
                return {"collected": True}

            with patch.object(managed_inventory, "discover") as discover, \
                 patch.object(managed_inventory, "collect_host") as collect, \
                 patch.object(managed_inventory, "project_result", side_effect=slow_collection), \
                 ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(server_jobs.process_next)
                try:
                    self.assertTrue(started.wait(10), "The collection did not start")
                    self.assertTrue(server_jobs.process_next())
                    with connect() as db:
                        self.assertEqual(db.execute("SELECT status FROM server_operations WHERE id = %s",
                                                    (collection_run,)).fetchone()["status"], "running")
                        status = db.execute("""
                            SELECT status FROM server_operations
                            WHERE project_id = %s AND payload->>'mode' = 'managed_reassessment'
                        """, (project,)).fetchone()["status"]
                        self.assertEqual(status, "completed")
                finally:
                    release.set()
                self.assertTrue(pending.result(timeout=10))
                discover.assert_not_called()
                collect.assert_not_called()
            with connect() as db:
                collection_state = db.execute("SELECT status, worker_slot FROM server_operations WHERE id = %s",
                                              (collection_run,)).fetchone()
                self.assertEqual(collection_state, {"status": "completed", "worker_slot": None})
                saved = db.execute("SELECT id, operation_id, report FROM managed_inventory_snapshots "
                                   "WHERE origin_snapshot_id = %s", (origin,)).fetchone()
                self.assertEqual(saved["report"][snapshot_storage.MARKER], snapshot_storage.SCHEME)
                self.assertEqual(managed_inventory.latest_hosts(db, project)[0]["id"], origin)
                persisted = db.execute("SELECT report, sha256 FROM managed_inventory_snapshots WHERE id = %s",
                                       (origin,)).fetchone()
                self.assertEqual(persisted, {"report": protected, "sha256": digest})
            html = admin.get(submitted.headers["location"])
            self.assertIn("Исходный снимок", html.text)
            self.assertNotIn("Адресов в диапазоне", html.text)
            downloaded = admin.get(f"{base}/{saved['id']}/download")
            self.assertEqual(downloaded.status_code, 200, downloaded.text)
            result = downloaded.json()["report"]
            self.assertEqual(result["facts_captured_at"], facts_time.isoformat())
            self.assertEqual(result["audit"]["catalogs"]["cve"]["id"], str(revision))
            match, = result["audit"]["vulnerability_matches"]
            self.assertEqual(match["id"], "CVE-2026-12345")
            self.assertEqual(match["version_evidence"], [
                {"source": "registry", "reference": "HKLM\\Example", "version": "2.1"}])
            evaluated = admin.get(f"{base}/{saved['id']}/download", params={"format": "html"})
            self.assertIn("HKLM\\Example", evaluated.text)
            for section in ("assignment", "topology", "processes", "configuration", "file-inventory"):
                self.assertIn(f'href="#{section}"', evaluated.text)
                self.assertIn(f'<details id="{section}">', evaluated.text)
            pdf = admin.get(f"{base}/{saved['id']}/download", params={"format": "pdf"})
            self.assertTrue(pdf.content.startswith(b"%PDF-"), pdf.content[:200])
            overview = admin.get(f"/projects/{project}/tasks/reports/{saved['operation_id']}", params={"format": "xml"})
            self.assertIn("Исходный снимок", overview.text)

            # Repeat the two tasks with the capture window closed for the whole week.
            policy = {**open_window, "deny": [[0, 10080]]}
            with connect() as db:
                closed_run = server_jobs.enqueue(db, "task", actor, project_id=collection_project,
                    task_id=collection_task, payload={**collection_payload, "window_policy": policy})["id"]
            submitted = admin.post(path, data={"csrf": self.csrf})
            self.assertEqual(submitted.status_code, 303)
            with patch.object(managed_inventory, "project_result") as blocked:
                self.assertTrue(server_jobs.process_next())
                self.assertFalse(server_jobs.process_next())
                blocked.assert_not_called()
            self.assertIn("Завершено", admin.get(submitted.headers["location"]).text)
            with connect() as db:
                completed = db.execute("""
                    SELECT count(*) AS count FROM server_operations
                    WHERE project_id = %s AND status = 'completed' AND payload->>'mode' = 'managed_reassessment'
                """, (project,)).fetchone()["count"]
                self.assertEqual(completed, 2)
                self.assertEqual(db.execute("SELECT status FROM server_operations WHERE id = %s",
                                            (closed_run,)).fetchone()["status"], "queued")
                # Simulate a worker stopped after saving a checkpoint and losing its PostgreSQL session.
                db.execute("""
                    UPDATE server_operations SET status = 'running', worker_slot = 2, result = %s WHERE id = %s
                """, (Jsonb({"partial": True}), closed_run))
            self.assertFalse(server_jobs.process_next())
            with connect() as db:
                interrupted = db.execute("SELECT status, worker_slot, result FROM server_operations WHERE id = %s",
                                         (closed_run,)).fetchone()
                self.assertEqual(interrupted, {"status": "failed", "worker_slot": None, "result": {"partial": True}})

    @classmethod
    def setUpClass(cls):
        cls.previous_url = os.getenv("AUDIT_DATABASE_URL")
        cls.admin_url = os.environ["AUDIT_TEST_DATABASE_URL"]
        cls.db_name = "audit_test_" + secrets.token_hex(8)
        with psycopg.connect(cls.admin_url, autocommit=True) as db:
            db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(cls.db_name)))
        cls.addClassCleanup(cls.dispose_db)
        os.environ["AUDIT_DATABASE_URL"] = make_conninfo(cls.admin_url, dbname=cls.db_name)
        migrate(through="001_core.sql")
        cls.password = secrets.token_urlsafe(24)
        for username in ("owner", "reader", "outsider"):
            with connect() as db:
                db.execute("INSERT INTO users(username, password_hash) VALUES (%s, %s)",
                           (username, auth.make_password(cls.password)))
        cls.project = add_project("Аудит инфраструктуры", "owner")
        cls.training_project = add_project("Модели отказов", "owner", simulated=True)
        cls.other = add_project("Изолированный проект", "outsider")
        grant_role(cls.project, "reader", "observer")
        migrate()
        migrate()
        with socket.socket() as addr:
            addr.bind(("127.0.0.1", 0))
            cls.address = f"127.0.0.1:{addr.getsockname()[1]}"
        cls.base = "http://" + cls.address
        cls.token = secrets.token_urlsafe(32)
        cls.env = {**os.environ, "AUDIT_HTTP_ADDR": cls.address, "AUDIT_WORKER_TOKEN": cls.token}
        cls.logs = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.logs.cleanup)
        cls.node_manifest = Path(cls.logs.name) / "node-sources.json"
        cls.node_manifest.write_text('{"sources":[]}', encoding="utf-8")
        cls.env["AUDIT_NODE_SOURCES_FILE"] = str(cls.node_manifest)
        cls.managed_manifest = Path(cls.logs.name) / "managed-inventory.json"
        cls.managed_manifest.write_text('{"groups":[]}', encoding="utf-8")
        cls.env["AUDIT_MANAGED_INVENTORY_FILE"] = str(cls.managed_manifest)
        cls.exchange_key = Path(cls.logs.name) / "exchange.pem"
        export_signature.create_key(cls.exchange_key, "Ключ обмена тестового сегмента")
        cls.env["AUDIT_CONSOLIDATION_SIGNING_KEY"] = str(cls.exchange_key)
        cls.server = cls.spawn("server", [sys.executable, "-m", "auditledger", "serve"])
        cls.addClassCleanup(cls.stop, cls.server)
        cls.client = httpx.Client(base_url=cls.base, timeout=5, trust_env=False)
        cls.addClassCleanup(cls.client.close)

        def ready():
            if cls.server.poll() is not None:
                raise AssertionError((Path(cls.logs.name) / "server.log").read_text(errors="replace"))
            try:
                return cls.client.get("/readyz").status_code == 200
            except httpx.ConnectError:
                return False

        until(ready)
        cls.login(cls.client, "owner")
        cls.csrf = cls.client.get("/api/v1/session").json()["csrf"]
        cls.auth_headers = {"X-CSRF-Token": cls.csrf}

    @classmethod
    def dispose_db(cls):
        if cls.previous_url is None:
            os.environ.pop("AUDIT_DATABASE_URL", None)
        else:
            os.environ["AUDIT_DATABASE_URL"] = cls.previous_url
        with psycopg.connect(cls.admin_url, autocommit=True) as db:
            db.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(cls.db_name)))

    @classmethod
    def spawn(cls, name, args):
        with (Path(cls.logs.name) / f"{name}.log").open("wb") as log:
            return subprocess.Popen(args, cwd=ROOT, env=cls.env, stdout=log, stderr=log)

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"], timeout=8,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            else:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    @classmethod
    def login(cls, client, name):
        response = client.post("/login", data={"username": name, "password": cls.password})
        if response.status_code != 303:
            raise AssertionError(response.status_code)

    def asset(self, project, label="Тестовый актив"):
        r = self.client.post(f"/api/v1/projects/{project}/assets", headers=self.auth_headers, json={"label": label})
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["id"]

    def synthetic_run(self, scenario):
        project = self.training_project
        r = self.client.post(
            f"/api/v1/projects/{project}/runs", headers=self.auth_headers,
            json={"asset_id": self.asset(project), "snapshot": training.snapshot(scenario).model_dump(mode="json")},
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["id"]

    def test_040_server_tasks_permissions_queue_and_schedule(self):
        path = f"/projects/{self.project}/tasks"
        form = {"csrf": self.csrf, "name": "Инфраструктура офиса", "mode": "inventory",
                "scope": "192.0.2.1-192.0.2.8", "interval": 0}
        invalid = self.client.post(path, data={**form, "scope": "invalid"})
        self.assertEqual(invalid.status_code, 422)
        self.assertIn("Укажите IP, подсеть CIDR", invalid.text)
        self.assertIn('value="invalid"', invalid.text)
        self.assertEqual(self.client.post(path, data={**form, "csrf": "invalid"}).status_code, 403)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            token, _ = auth.login("reader", self.password, "192.0.2.60")
            reader.cookies.set(auth.COOKIE, token)
            observer = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.post(path, data={**form, "csrf": observer}).status_code, 403)
            self.assertNotIn("Новое задание", reader.get(path).text)
        self.assertEqual(self.client.post(path, data=form).status_code, 303)
        with connect() as db:
            task = db.execute("SELECT id, next_at FROM project_tasks WHERE name = %s", (form["name"],)).fetchone()
        self.assertIsNone(task["next_at"])
        root = f'{path}/{task["id"]}'
        created = self.client.post(root + "/start", data={"csrf": self.csrf})
        self.assertEqual(created.status_code, 303)
        self.assertIn("В очереди", self.client.get(created.headers["location"]).text)
        self.assertEqual(self.client.post(root + "/start", data={"csrf": self.csrf}).headers["location"], path)
        self.assertEqual(self.client.post(root + "/cancel", data={"csrf": self.csrf}).status_code, 303)
        self.assertIn("Отменено", self.client.get(created.headers["location"]).text)
        again = self.client.post(root + "/start", data={"csrf": self.csrf})
        self.assertTrue(server_jobs.process_next())
        result = self.client.get(again.headers["location"])
        self.assertEqual(result.status_code, 200)
        self.assertIn("Завершено", result.text)
        self.assertIn("Адресов в области", result.text)
        with connect() as db:
            row = db.execute("SELECT result FROM server_operations WHERE task_id = %s AND status = 'completed'",
                             (task["id"],)).fetchone()
            self.assertEqual(row["result"]["range_size"], 8)
            db.execute("UPDATE project_tasks SET interval_minutes = 60, next_at = now() WHERE id = %s", (task["id"],))
        self.assertTrue(server_jobs.process_next())
        self.assertFalse(server_jobs.process_next())
        self.assertEqual(self.client.post(root + "/pause", data={"csrf": self.csrf}).status_code, 303)
        self.assertIn("Расписание приостановлено", self.client.get(path).text)
        self.assertEqual(self.client.post(root + "/resume", data={"csrf": self.csrf}).status_code, 303)
        self.assertIn("следующий запуск", self.client.get(path).text)

    def test_041_server_maintenance_permissions_and_import(self):
        self.assertEqual(self.client.get("/settings").status_code, 403)
        auth.set_server_admin("owner", True)
        try:
            page = self.client.get("/settings")
            self.assertEqual(page.status_code, 200)
            self.assertIn("Обновить БДУ", page.text)
            self.assertIn("Ежедневный полный архив", page.text)
            self.assertEqual(self.client.post("/settings/update/bdu", data={"csrf": "invalid"}).status_code, 403)
            self.assertEqual(self.client.post("/settings/update/software", data={
                "csrf": self.csrf, "package": "../outside.zip",
            }).status_code, 422)
            self.assertEqual(self.client.post("/settings/update/bdu", data={"csrf": self.csrf}).status_code, 303)
            self.assertEqual(self.client.post("/settings/update/bdu", data={"csrf": self.csrf}).status_code, 303)
            with tempfile.TemporaryDirectory() as folder:
                directory = Path(folder).resolve()
                (directory / "bdu").mkdir()
                catalog.write_package(directory / "bdu/test.zip", "bdu", "selection",
                                      [("sample.xml", bdu.URL, BDU_SYNTHETIC)])
                def import_fixture(kind, payload):
                    return real_import(kind, {"package": "test.zip"})

                real_import = maintenance.apply_operation
                with patch.dict(os.environ, {"AUDIT_UPDATE_INBOX": str(directory)}), \
                        patch("auditledger.maintenance.apply_operation", side_effect=import_fixture):
                    self.assertTrue(server_jobs.process_next(maintenance=True))
                    self.assertFalse(server_jobs.process_next(maintenance=True))
            history = self.client.get("/settings")
            self.assertIn("Завершено", history.text)
            self.assertIn("Записей в редакции: 1", history.text)
            self.assertIn("Выборка", history.text)
        finally:
            auth.set_server_admin("owner", False)

    def test_043_window_enforcement_preserves_queued_profile(self):
        path = f"/projects/{self.project}/tasks"
        fixed = "2026-11-30 14:30+00"
        with connect() as db:
            from auditledger import task_windows
            from psycopg.types.json import Jsonb

            window = task_windows.policy(db, "Asia/Irkutsk", "1 22:00-06:00", "1 23:00-23:30")
            zone = lambda instant: db.execute("SELECT audit_task_window_open(%s, %s) AS yes",
                                              (Jsonb(window), instant)).fetchone()["yes"]
            self.assertTrue(zone(fixed))
            self.assertFalse(zone("2026-11-30 15:15+00"))
            self.assertTrue(zone("2026-11-30 20:45+00"))
            self.assertFalse(zone("2026-11-30 22:00+00"))
            weekday = db.execute("SELECT extract(isodow FROM now() AT TIME ZONE 'UTC')::int AS value").fetchone()["value"]
        weekday = weekday % 7 + 1
        form = {"csrf": self.csrf, "name": "Окно обслуживания", "mode": "inventory",
                "allow_text": f"{weekday} 00:00-24:00"}
        self.assertEqual(self.client.post(path, data=form).status_code, 303)
        with connect() as db:
            task = db.execute("SELECT id FROM project_tasks WHERE name = %s", (form["name"],)).fetchone()["id"]
        run = self.client.post(f"{path}/{task}/start", data={"csrf": self.csrf})
        self.assertIn("Ждёт окна", self.client.get(run.headers["location"]).text)
        self.assertFalse(server_jobs.process_next())
        edited = self.client.post(f"{path}/{task}/edit", data={**form, "name": "Новое имя", "allow_text": ""})
        self.assertEqual(edited.status_code, 303)
        self.assertFalse(server_jobs.process_next())
        self.assertEqual(self.client.post(f"{path}/{task}/cancel", data={"csrf": self.csrf}).status_code, 303)
        self.assertEqual(self.client.post(f"{path}/{task}/start", data={"csrf": self.csrf}).status_code, 303)
        self.assertTrue(server_jobs.process_next())

    def test_045_dependency_and_exclusive_job_wait_for_their_prerequisites(self):
        project = add_project("Зависимые задания", "owner")
        other = add_project("Параллельный проект для эксклюзива", "owner")
        form = {"csrf": self.csrf, "mode": "inventory"}

        def create(project_id, name, **settings):
            response = self.client.post(f"/projects/{project_id}/tasks", data={**form, "name": name, **settings})
            self.assertEqual(response.status_code, 303, response.text)
            with connect() as db:
                return db.execute("SELECT id FROM project_tasks WHERE project_id = %s AND name = %s",
                                  (project_id, name)).fetchone()["id"]

        def request_start(project_id, task):
            response = self.client.post(f"/projects/{project_id}/tasks/{task}/start", data={"csrf": self.csrf})
            self.assertEqual(response.status_code, 303)

        prerequisite = create(project, "Импорт")
        exclusive = create(project, "Оценка", after_task_id=str(prerequisite), exclusive="true")
        competing = create(other, "Длительное задание")
        cycle = self.client.post(f"/projects/{project}/tasks/{prerequisite}/edit",
                                 data={**form, "name": "Импорт", "after_task_id": str(exclusive)})
        self.assertEqual(cycle.status_code, 422)
        request_start(project, exclusive)
        self.assertFalse(server_jobs.process_next())
        self.assertIn("Ждёт предварительное задание", self.client.get(f"/projects/{project}/tasks").text)
        request_start(other, competing)
        started, release = Event(), Event()
        execute = server_jobs.execute

        def slow(operation):
            if operation["task_id"] == competing:
                started.set()
                self.assertTrue(release.wait(20))
                return {"finished": True}
            return execute(operation)

        with patch.object(server_jobs, "execute", side_effect=slow), ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(server_jobs.process_next)
            try:
                self.assertTrue(started.wait(10))
                request_start(project, prerequisite)
                self.assertTrue(server_jobs.process_next())
                self.assertFalse(server_jobs.process_next())
                self.assertIn("Ждёт эксклюзивного запуска", self.client.get(f"/projects/{project}/tasks").text)
            finally:
                release.set()
            self.assertTrue(pending.result(timeout=10))
        self.assertTrue(server_jobs.process_next())
        with connect() as db:
            rows = db.execute("""
                SELECT task_id, status FROM server_operations WHERE task_id IN (%s, %s, %s)
            """, (prerequisite, exclusive, competing)).fetchall()
            self.assertEqual({row["task_id"]: row["status"] for row in rows},
                             {task: "completed" for task in (prerequisite, exclusive, competing)})

    def test_044_shared_profile_and_comparison_use_saved_run_parameters(self):
        project = add_project("Сравнение сервера", "owner")
        path = f"/projects/{project}/tasks"
        profile_form = {"csrf": self.csrf, "name": "Проверка офиса", "mode": "pipeline",
                        "platform": "windows", "parallelism": 1}
        self.assertEqual(self.client.post(path + "/profiles", data=profile_form).status_code, 303)
        self.assertEqual(self.client.post(path + "/profiles", data=profile_form).status_code, 422)
        with connect() as db:
            profile = db.execute("SELECT id FROM assessment_profiles WHERE project_id = %s", (project,)).fetchone()["id"]
        form = {"csrf": self.csrf, "mode": "inventory", "name": "Сегмент 1", "scope": "192.0.2.0/24",
                "assessment_profile_id": str(profile)}
        self.assertEqual(self.client.post(f"/projects/{self.other}/tasks", data=form).status_code, 404)
        self.assertEqual(self.client.post(f"/projects/{self.project}/tasks", data=form).status_code, 422)
        self.assertEqual(self.client.post(path, data=form).status_code, 303)
        second_form = {key: value for key, value in form.items() if key != "mode"}
        self.assertEqual(self.client.post(path, data={**second_form, "name": "Сегмент 2"}).status_code, 303)
        with connect() as db:
            self.assertEqual(db.execute("SELECT count(*) AS n FROM project_tasks WHERE assessment_profile_id = %s",
                                        (profile,)).fetchone()["n"], 2)
            task = db.execute("SELECT id FROM project_tasks WHERE project_id = %s AND name = 'Сегмент 1'",
                              (project,)).fetchone()["id"]
        temporary = Path(self.logs.name) / "task-comparison"
        temporary.mkdir()
        key_path = temporary / "collector.pem"
        key = export_signature.create_key(key_path, "Сборщик")
        prepared = temporary / "prepared.xml"
        prepared.write_bytes(OVAL_XML)
        def publish():
            fleet_publish.publish(prepared, temporary, "windows", "oval-results", address="192.0.2.15",
                                  signing_key=key_path, project=project, source_id="compare")

        old_manifest = self.node_manifest.read_bytes()
        self.addCleanup(self.node_manifest.write_bytes, old_manifest)
        self.node_manifest.write_text(json.dumps({"collections": [
            {"project_id": str(project), "id": "compare", "name": "Сборщик", "path": str(temporary),
             "collector_keys": [key.model_dump()]}
        ]}), encoding="utf-8")
        publish()
        first = self.client.post(f"{path}/{task}/start", data={"csrf": self.csrf})
        self.assertEqual(first.status_code, 303)
        self.assertEqual(self.client.post(f"{path}/profiles/{profile}",
                        data={**profile_form, "name": "Оценка рабочих мест", "parallelism": 2}).status_code, 303)
        baseline = httpx.URL(first.headers["location"]).params["operation"]
        with patch.dict(os.environ, {"AUDIT_NODE_SOURCES_FILE": str(self.node_manifest)}):
            self.assertTrue(server_jobs.process_next())
            prepared.write_bytes(OVAL_XML.replace(b'version="3" result="true"', b'version="3" result="false"'))
            publish()
            later = self.client.post(f"{path}/{task}/start", data={"csrf": self.csrf})
            self.assertTrue(server_jobs.process_next())
        current = httpx.URL(later.headers["location"]).params["operation"]
        with connect() as db:
            snapshots = [db.execute("SELECT payload FROM server_operations WHERE id = %s",
                                   (item,)).fetchone()["payload"] for item in (baseline, current)]
        self.assertEqual([item["parallelism"] for item in snapshots], [1, 2])
        self.assertEqual([item["profile_name"] for item in snapshots], ["Проверка офиса", "Оценка рабочих мест"])
        target = self.client.get(path + "/compare", params={"current": current})
        self.assertEqual(target.status_code, 303)
        comparison = self.client.get(target.headers["location"])
        self.assertEqual(comparison.status_code, 200)
        self.assertIn("Устранено", comparison.text)
        self.assertIn("Illustrative device advisory", comparison.text)
        self.assertEqual(self.client.get(f"/projects/{self.project}/tasks/compare",
                                         params={"current": current}).status_code, 404)

    def test_042_daily_cve_archive_publication_is_atomic(self):
        record = {"dataType": "CVE_RECORD", "dataVersion": "5.1",
                  "cveMetadata": {"cveId": "CVE-2099-0001", "state": "REJECTED",
                                "dateRejected": "2026-01-01T01:01:00.000Z",
                                "assignerOrgId": "b76a2107-4410-4e73-b5be-84171fd7555d"},
                  "containers": {"cna": {
                      "providerMetadata": {"orgId": "b76a2107-4410-4e73-b5be-84171fd7555d"},
                      "rejectedReasons": [{"lang": "en", "value": "Synthetic test."}]}}}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "daily.zip"
            asset = {"date": "2099-01-02", "url": "https://example.invalid/daily.zip"}
            inner = BytesIO()
            with ZipFile(inner, "w") as zip_file:
                zip_file.writestr("cves/2099/0xxx/CVE-2099-0001.json", json.dumps(record))
            with ZipFile(path, "w") as zip_file:
                zip_file.writestr("cves.zip", inner.getvalue())
            asset.update(size=path.stat().st_size, sha256=sha256(path.read_bytes()).hexdigest())
            with connect() as db:
                result = cve_baseline.publish(db, path, asset)
            self.assertEqual(result["records"], 1)
            with connect() as db:
                self.assertTrue(cve_baseline.publish(db, path, asset)["duplicate"])
            with ZipFile(path, "w") as zip_file:
                zip_file.writestr("cves/2099/0xxx/CVE-2099-0002.json", json.dumps(record))
            asset.update(size=path.stat().st_size, sha256=sha256(path.read_bytes()).hexdigest())
            with self.assertRaises(CatalogError), connect() as db:
                cve_baseline.publish(db, path, asset)
            with connect() as db:
                active = db.execute("SELECT active_revision FROM catalog_sources WHERE name = 'cve'").fetchone()
                self.assertEqual(str(active["active_revision"]), result["revision"])

    def worker_call(self, path, worker, **fields):
        return self.client.post(
            f"/internal/v1/{path}", headers={"Authorization": f"Bearer {self.token}"},
            json={"protocol": 1, "engine_version": "0.1.0", "worker": worker, **fields},
        )

    def test_01_migration_preserves_rows_and_access(self):
        self.assertEqual(self.client.get(f"/projects/{self.project}").status_code, 200)
        self.assertEqual(self.client.get(f"/projects/{self.other}").status_code, 404)
        self.assertEqual(self.client.post(f"/api/v1/projects/{self.project}/assets",
                                          json={"label": "no csrf"}).status_code, 403)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            self.assertEqual(reader.get(f"/projects/{self.project}").status_code, 200)
            self.assertEqual(reader.get(f"/projects/{self.other}").status_code, 404)
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.post(f"/api/v1/projects/{self.project}/assets",
                                         headers={"X-CSRF-Token": csrf}, json={"label": "Reader"}).status_code, 403)
        response = self.client.post(f"/api/v1/projects/{self.project}/runs", headers=self.auth_headers,
                                    json={"asset_id": self.asset(self.project),
                                          "snapshot": training.snapshot("baseline").model_dump(mode="json")})
        self.assertEqual(response.status_code, 422)

    def test_network_monitor_tracks_changes_against_authorized_baseline(self):
        project = add_project("Эталон сети", "owner")
        grant_role(project, "reader", "observer")
        root = f"/projects/{project}/network"
        monitor = root + "/monitor"
        before = json.dumps([{"address": "192.0.2.10", "platform": "windows", "os_name": "Windows 10",
                              "hostname": "alpha.example.test", "mac": "00-a0-01-02-03-04"}]).encode()
        after = before.replace(b"alpha.example.test", b"beta.example.test").replace(b"03-04", b"03-08")

        def upload(source, data):
            result = self.client.post(root, data={"csrf": self.csrf, "source": source},
                                      files={"report": ("observation", data)})
            self.assertEqual(result.status_code, 303, result.text)

        upload("osquery", before)
        upload("wireshark-ipv4", IPV4_CSV)
        page = self.client.get(monitor)
        self.assertEqual(page.status_code, 200, page.text)
        first = re.search(r'name="fingerprint" value="([0-9a-f]{64})"', page.text).group(1)
        form = {"csrf": self.csrf, "fingerprint": first}
        self.assertEqual(self.client.post(monitor + "/baseline", data={**form, "csrf": "invalid"}).status_code, 403)
        self.assertEqual(self.client.post(monitor + "/baseline", data=form).status_code, 303)
        upload("osquery", after)
        upload("wireshark-ipv4", IPV4_CSV.replace(b"192.0.2.30", b"192.0.2.40"))
        self.assertEqual(self.client.post(monitor + "/baseline", data=form).status_code, 409)
        html = self.client.get(monitor).text
        for label in ("Изменилась идентификация", "alpha.example.test", "beta.example.test", "00:a0:01:02:03:08",
                      "Вне эталона", "Нет в текущих данных", "192.0.2.40"):
            self.assertIn(label, html)
        result = self.client.get(monitor, params={"status": "missing"})
        self.assertIn("192.0.2.30", result.text)
        self.assertNotIn("192.0.2.40", result.text)
        with connect() as db:
            stored = db.execute("SELECT count(*) AS total FROM network_baselines WHERE project_id=%s", (project,)).fetchone()
            self.assertEqual(stored["total"], 1)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            self.assertEqual(reader.get(monitor).status_code, 200)
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.post(monitor + "/baseline", data={**form, "csrf": csrf}).status_code, 403)
            self.assertEqual(reader.get(monitor.replace(str(project), str(self.other))).status_code, 404)

    def test_network_reports_are_project_scoped_and_idempotent(self):
        url = f"/projects/{self.project}/network"
        for source, name, data, count in (
            ("nmap", "audit.xml", NMAP_XML, 2), ("wireshark", "summary.csv", CAPINFOS_CSV, 1),
        ):
            for _ in range(count):
                response = self.client.post(url, data={"csrf": self.csrf, "source": source},
                                            files={"report": (name, data)})
                self.assertEqual(response.status_code, 303, response.text)
        page = self.client.get(url)
        self.assertEqual(page.status_code, 200)
        self.assertIn("2001:db8::10", page.text)
        self.assertIn("443/tcp", page.text)
        self.assertIn("903 байт", page.text)
        self.assertNotIn("must-not-store", page.text)
        with connect() as db:
            reports = db.execute("SELECT source FROM network_observations WHERE project_id = %s",
                                 (self.project,)).fetchall()
            self.assertCountEqual([report["source"] for report in reports], ["nmap", "wireshark"])
        self.assertEqual(self.client.get(f"/projects/{self.other}/network").status_code, 404)
        for source, data in (("wireshark-ipv4", IPV4_CSV), ("wireshark-ipv6", IPV6_CSV)):
            response = self.client.post(url, data={"csrf": self.csrf, "source": source},
                                        files={"report": ("connections.csv", data)})
            self.assertEqual(response.status_code, 303, response.text)
        graph = self.client.get(url + "/topology")
        self.assertEqual(graph.status_code, 200)
        self.assertEqual(graph.text.count('class="topology-edge"'), 3)
        self.assertIn("192.0.2.10", graph.text)
        self.assertIn("2001:db8::20", graph.text)
        self.assertIn("443/tcp", graph.text)
        self.assertEqual(self.client.get(f"/projects/{self.other}/network/topology").status_code, 404)
        invalid = self.client.post(url, data={"csrf": self.csrf, "source": "nmap"},
                                   files={"report": ("bad.xml", b"<bad>")})
        self.assertEqual(invalid.status_code, 422)
        with httpx.Client(base_url=self.base, trust_env=False, timeout=5) as reader:
            self.login(reader, "reader")
            self.assertEqual(reader.get(url).status_code, 200)
            attempt = reader.post(url, data={"csrf": reader.get("/api/v1/session").json()["csrf"], "source": "nmap"},
                                  files={"report": ("audit.xml", NMAP_XML)})
            self.assertEqual(attempt.status_code, 403)

    def test_manual_network_analysis_import_filters_and_project_scope(self):
        project = add_project("Ручной анализ сети", "owner")
        reader_name = "manual-analysis-reader"
        with connect() as db:
            db.execute("INSERT INTO users(username, password_hash) VALUES (%s, %s)",
                       (reader_name, auth.make_password(self.password)))
        grant_role(project, reader_name, "observer")
        url = f"/projects/{project}/network/analysis"
        self.assertIn("В этом проекте ещё нет отчётов", self.client.get(url).text)
        self.assertIn("Вывод Nmap", self.client.get(url).text)
        help_page = self.client.post(url + "/nmap", data={"csrf": self.csrf, "command": "nmap --help"})
        self.assertEqual(help_page.status_code, 200)
        self.assertIn("Проверяет TCP-порт", help_page.text)
        denied = self.client.post(url + "/nmap", data={"csrf": self.csrf, "command": "nmap -sT -p 8080 192.0.2.10"})
        self.assertEqual(denied.status_code, 422)

        def upload(source, name, contents, csrf=self.csrf):
            return self.client.post(url, data={"csrf": csrf, "source": source}, files={"report": (name, contents)})

        scan = NMAP_XML.replace(b"    <ports>", b'    <hostnames><hostname name="edge.example"/></hostnames><ports>')
        self.assertEqual(upload("nmap", "scan.xml", scan, "invalid").status_code, 403)
        invalid = upload("nmap", "bad.xml", b"<invalid/>")
        self.assertEqual(invalid.status_code, 422)
        self.assertIn('role="alert"', invalid.text)
        result = upload("nmap", "scan.xml", scan)
        self.assertEqual(result.status_code, 303, result.text)
        location = result.headers["location"]
        self.assertEqual(upload("nmap", "scan.xml", scan).headers["location"], location)
        for suffix in ("&q=EDGE.EXAMPLE&port=", "&port=443", "&q=https"):
            page = self.client.get(location + suffix)
            self.assertEqual(page.status_code, 200, page.text)
            self.assertIn("443/tcp", page.text)
            self.assertIn("edge.example", page.text)
        self.assertNotIn("443/tcp", self.client.get(location + "&port=22").text)
        self.assertEqual(self.client.get(location + "&port=65536").status_code, 422)
        self.assertEqual(self.client.get(location.replace(str(project), str(self.project))).status_code, 404)
        self.assertEqual(self.client.get(location.replace("tool=nmap", "tool=wireshark")).status_code, 404)
        self.assertIn("443/tcp", self.client.get(url.removesuffix("/analysis")).text)

        capture = upload("wireshark", "stats.csv", CAPINFOS_CSV)
        self.assertEqual(capture.status_code, 303, capture.text)
        self.assertIn("<dd>903</dd>", self.client.get(capture.headers["location"]).text)
        for source, data, address in (("wireshark-ipv4", IPV4_CSV, "192.0.2.20"),
                                      ("wireshark-ipv6", IPV6_CSV, "2001:db8::30")):
            conversations = upload(source, "flows.csv", data)
            self.assertEqual(conversations.status_code, 303, conversations.text)
            location = conversations.headers["location"]
            overview = self.client.get(location + "&min_packets=&q=")
            self.assertEqual(overview.status_code, 200, overview.text)
            self.assertIn(address, overview.text)
            self.assertNotIn(address, self.client.get(location + "&min_packets=17").text)
        with httpx.Client(base_url=self.base, trust_env=False, timeout=5) as reader:
            token, _ = auth.login(reader_name, self.password, "192.0.2.189")
            reader.cookies.set(auth.COOKIE, token)
            self.assertEqual(reader.get(url).status_code, 200)
            csrf = reader.get("/api/v1/session").json()["csrf"]
            response = reader.post(url, data={"csrf": csrf, "source": "nmap"}, files={"report": ("scan.xml", scan)})
            self.assertEqual(response.status_code, 403)
            self.assertEqual(reader.post(url + "/nmap", data={"csrf": csrf, "command": "nmap --help"}).status_code, 403)
            self.assertEqual(reader.post(url + "/capture", data={"csrf": csrf}).status_code, 403)

    def test_storage_preview_and_scheduled_cleanup_preserve_referenced_data(self):
        url = "/settings/storage"
        self.assertEqual(self.client.get(url).status_code, 403)
        auth.set_server_admin("owner", True)
        self.addCleanup(auth.set_server_admin, "owner", False)
        project = add_project("Проверка срока хранения", "owner")

        def disable():
            with connect() as db:
                db.execute("UPDATE data_retention_policy SET reports_days = 0, catalogs_days = 0, next_at = NULL")

        self.addCleanup(disable)
        self.assertIsNone(retention.run_due())
        with connect() as db:
            owner = db.execute("SELECT id FROM users WHERE username = 'owner'").fetchone()["id"]
            old, referenced, recent = [db.execute("""
                INSERT INTO network_observations(project_id, submitter, source, sha256, summary, created_at)
                VALUES (%s, %s, 'nmap', %s, %s, now() - make_interval(days => %s)) RETURNING id
            """, (project, owner, str(index) * 64, Jsonb({"hosts": []}), days)).fetchone()["id"]
                for index, days in enumerate((90, 90, 1))]
            db.execute("""
                INSERT INTO segmentation_reports(project_id, submitter, observation_id, policy_sha256, evidence_sha256,
                    evaluator_version, policy, results) VALUES (%s, %s, %s, %s, %s, 1, '{}', '{}')
            """, (project, owner, referenced, "a" * 64, "b" * 64))
            db.execute("INSERT INTO catalog_sources(name) VALUES ('retention-qa')")
            old_revision, active, used = [db.execute("""
                INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage, created_at)
                VALUES ('retention-qa', %s, 'Тестовая редакция', 'selection', now() - interval '90 days') RETURNING id
            """, (str(index) * 64,)).fetchone()["id"] for index in range(3)]
            db.execute("UPDATE catalog_sources SET active_revision = %s WHERE name = 'retention-qa'", (active,))
            db.execute("""
                INSERT INTO catalog_documents(revision_id, original_name, upstream_url, original, sha256)
                VALUES (%s, 'fixture.xml', 'https://example.invalid/', %s, %s)
            """, (old_revision, b"fixture", "c" * 64))
            db.execute("""
                INSERT INTO catalog_records(revision_id, external_id, kind, normalized, original_name, sha256)
                VALUES (%s, 'fixture', 'qa', '{}', 'fixture.xml', %s)
            """, (old_revision, "d" * 64))
            assessment = db.execute("""
                INSERT INTO applicability_reports(project_id, submitter, asset, input_sha256, ruleset, inventory,
                    results, created_at)
                VALUES (%s, %s, 'retention-host', %s, 'qa', '{}', %s, now() - interval '90 days') RETURNING id
            """, (project, owner, "e" * 64, Jsonb([{"catalog": {"revision": str(used)}}]))).fetchone()["id"]
            task = db.execute("""
                INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
                VALUES (%s, %s, %s, 'История отчёта', 'signed_exports', 'any', 0) RETURNING id
            """, (project, owner, owner)).fetchone()["id"]
            link = f"/projects/{project}/network/applicability?report_id={assessment}"
            db.execute("""
                INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, result, finished_at)
                VALUES ('task', %s, %s, %s, 'completed', %s, now())
            """, (project, task, owner, Jsonb({"outcomes": [{"link": link}]})))
        page = self.client.get(url)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn("Очистка выключена", page.text)
        form = {"csrf": self.csrf, "reports_days": 30, "catalogs_days": 60, "intent": "preview"}
        self.assertEqual(self.client.post(url, data={**form, "csrf": "invalid"}).status_code, 403)
        self.assertEqual(self.client.post(url, data={**form, "reports_days": -1}).status_code, 422)
        for headers in ({"Origin": "https://different-site.invalid"}, {"Origin": "null"},
                        {"Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(self.client.post(url, data=form, headers=headers).status_code, 403)
        preview = self.client.post(url, data=form, headers={"Origin": self.base, "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertIn("<td>Сетевые наблюдения</td><td>1</td>", preview.text)
        self.assertIn("<td>Архивные редакции каталогов</td><td>1</td>", preview.text)
        self.assertIsNone(retention.run_due())
        saved = self.client.post(url, data={**form, "intent": "save"})
        self.assertEqual(saved.status_code, 303, saved.text)
        self.assertIn("Сроки хранения сохранены", self.client.get(saved.headers["location"]).text)

        counts = retention.run_due()
        self.assertEqual(counts.get("network_observations"), 1, counts)
        self.assertEqual(counts.get("catalog_revisions"), 1, counts)
        self.assertIsNone(retention.run_due())
        with connect() as db:
            remaining = db.execute("SELECT id FROM network_observations WHERE id = ANY(%s)",
                                   ([old, referenced, recent],)).fetchall()
            self.assertCountEqual([row["id"] for row in remaining], [referenced, recent])
            remaining = db.execute("SELECT id FROM catalog_revisions WHERE source = 'retention-qa'").fetchall()
            self.assertCountEqual([row["id"] for row in remaining], [active, used])
            self.assertFalse(db.execute("SELECT 1 FROM catalog_documents WHERE revision_id = %s", (old_revision,)).fetchone())
            self.assertTrue(db.execute("SELECT 1 FROM audit_events WHERE event = 'retention_cleanup'").fetchone())
        self.assertIn("Удалено за проход", self.client.get(url).text)

        with connect() as db:
            scheduled = db.execute("""
                INSERT INTO network_observations(project_id, submitter, source, sha256, summary, created_at)
                VALUES (%s, %s, 'nmap', %s, '{}', now() - interval '90 days') RETURNING id
            """, (project, owner, "f" * 64)).fetchone()["id"]
        self.assertEqual(self.client.post(url, data={**form, "intent": "save"}).status_code, 303)
        scheduler = self.spawn("retention-scheduler", [sys.executable, "-m", "auditledger", "scheduler"])
        self.addCleanup(self.stop, scheduler)

        def scheduled_cleanup_completed():
            self.assertIsNone(scheduler.poll(), (Path(self.logs.name) / "retention-scheduler.log").read_text(errors="replace"))
            with connect() as db:
                return db.execute("SELECT id FROM network_observations WHERE id = %s", (scheduled,)).fetchone() is None

        until(scheduled_cleanup_completed)

    def test_segmentation_assessment_is_scoped_to_log_and_keeps_evidence(self):
        network_path = f"/projects/{self.project}/network"
        path = network_path + "/segmentation"
        demo = self.client.get(path + "?demo=true")
        self.assertEqual(demo.status_code, 200)
        for status in ("Учебные данные", "Конфликт с запретом", "Соответствует правилу", "Недостаточно данных"):
            self.assertIn(status, demo.text)
        policy = self.client.get(path + "/sample/policy")
        self.assertEqual(policy.status_code, 200)
        sample = self.client.get(path + "/sample/log")
        self.assertEqual(sample.status_code, 200)
        puts = {"csrf": self.csrf, "source": "zeek-conn"}
        log = {"report": ("conn.log", sample.content)}
        self.assertEqual(self.client.post(network_path, data=puts, files=log).status_code, 303)
        with connect() as db:
            imported = db.execute("""
                SELECT id, sha256 FROM network_observations WHERE project_id = %s AND source = 'zeek-conn'
                AND summary->'tcp_evidence'->>'rows' = '3'
            """, (self.project,)).fetchone()
            db.execute("UPDATE network_observations SET summary = summary - 'tcp_evidence' WHERE id = %s",
                       (imported["id"],))
        form = {"csrf": self.csrf, "observation_id": str(imported["id"])}
        files = {"report": ("policy.json", policy.content)}
        old = self.client.post(path, data=form, files=files)
        self.assertEqual(old.status_code, 303, old.text)
        self.assertIn("Отчёт сохранён в старом формате", self.client.get(old.headers["location"]).text)
        self.assertEqual(self.client.post(network_path, data=puts, files=log).status_code, 303)
        saved = self.client.post(path, data=form, files=files)
        self.assertEqual(saved.status_code, 303, saved.text)
        report_path = saved.headers["location"]
        self.assertNotEqual(report_path, old.headers["location"])
        self.assertIn("Отчёт сохранён в старом формате", self.client.get(old.headers["location"]).text)
        self.assertEqual(self.client.post(path, data=form, files=files).headers["location"], report_path)
        result = self.client.get(report_path)
        self.assertEqual(result.status_code, 200, result.text)
        for clue in (imported["sha256"], "Конфликт с запретом", "Строка 1", "TCP/8443", "Недостаточно данных"):
            self.assertIn(clue, result.text)
        self.assertEqual(self.client.post(path, data={**form, "csrf": "invalid"}, files=files).status_code, 403)
        self.assertEqual(self.client.post(path, data=form, files={"report": ("bad.json", b"{}")}).status_code, 422)
        training_path = path.replace(str(self.project), str(self.training_project))
        self.assertEqual(self.client.get(training_path + "?demo=true").status_code, 200)
        self.assertEqual(self.client.post(training_path, data=form, files=files).status_code, 422)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.get(report_path).status_code, 200)
            self.assertEqual(reader.post(path, data={**form, "csrf": csrf}, files=files).status_code, 403)
        with httpx.Client(base_url=self.base, trust_env=False) as outsider:
            self.login(outsider, "outsider")
            csrf = outsider.get("/api/v1/session").json()["csrf"]
            other_path = path.replace(str(self.project), str(self.other))
            self.assertEqual(outsider.post(other_path, data={**form, "csrf": csrf}, files=files).status_code, 404)
            self.assertEqual(outsider.get(report_path.replace(str(self.project), str(self.other))).status_code, 404)
        with connect() as db:
            events = db.execute("""
                SELECT count(*) AS count FROM audit_events
                WHERE event = 'segmentation_report_created' AND project_id = %s
            """, (self.project,)).fetchone()
            self.assertEqual(events["count"], 2)

    def test_node_report_range_keeps_successes_and_checks_project_access(self):
        root = Path(self.logs.name)
        windows_file, linux_file = root / "windows-report.xml", root / "linux-facts.json"
        windows_file.write_bytes(OVAL_XML)
        first = f"/projects/{self.project}/network"
        path = first + "/node-reports"
        linux = self.client.get(first + "/applicability/example").json()
        linux.update(asset="192.0.2.16", method="local_snapshot")
        linux_file.write_text(json.dumps(linux), encoding="utf-8")

        def profile(source_id, asset, file, name, **extra):
            return {"id": source_id, "project_id": str(self.project), "name": name, "asset": asset,
                    "platform": "windows", "format": "oval-results", "path": str(file), **extra}

        profiles = [
            profile("win-oval", "192.0.2.15", windows_file, "Windows OVAL",
                    expected_hostname="windows-lab.example"),
            {**profile("linux-json", "192.0.2.16", linux_file, "Linux inventory"),
             "platform": "linux", "format": "inventory"},
            profile("missing", "192.0.2.17", root / "missing-from-node.xml", "Missing export"),
            profile("outside", "198.51.100.12", windows_file, "Outside range"),
            {**profile("foreign", "192.0.2.18", windows_file, "Foreign project"), "project_id": str(self.other)},
        ]
        self.node_manifest.write_text(json.dumps({"sources": profiles}), encoding="utf-8")
        chosen = self.client.get(path, params={"scope": "192.0.2.0/24"})
        self.assertEqual(chosen.status_code, 200, chosen.text)
        self.assertIn("Windows OVAL", chosen.text)
        self.assertIn("Linux inventory", chosen.text)
        self.assertNotIn("Foreign project", chosen.text)
        self.assertNotIn("Outside range", chosen.text)
        self.assertNotIn(windows_file.name, chosen.text)

        data = {"csrf": self.csrf, "scope": "192.0.2.15-192.0.2.17"}
        batch = self.client.post(path + "/pull", data=data)
        self.assertEqual(batch.status_code, 200, batch.text)
        self.assertEqual(batch.text.count("Открыть отчёт"), 2)
        self.assertIn("Выгрузка отсутствует", batch.text)
        self.assertEqual(self.client.post(path + "/pull", data={**data, "scope": "example.org"}).status_code, 422)
        self.assertEqual(self.client.post(path + "/pull", data={**data, "csrf": "wrong"}).status_code, 403)

        again = self.client.post(path + "/pull", data={"csrf": self.csrf, "source_id": "win-oval"})
        self.assertEqual(again.status_code, 303, again.text)
        result = self.client.get(again.headers["location"])
        self.assertEqual(result.status_code, 200, result.text)
        for item in ("oval:example:def:1", "Условие уязвимости выполнено", "Проверка пропущена",
                     "Недостаточно данных", "Ошибка проверки", "Результатов других классов 1"):
            self.assertIn(item, result.text)
        findings, policies = result.text.split("Исправления и конфигурация", 1)
        self.assertNotIn("oval:example:def:7", findings)
        self.assertIn("oval:example:def:7", policies)
        report_id = result.url.params["report_id"]
        export = f"{path}/{report_id}/export"
        self.assertIn("Сохранённые отчёты", self.client.get(path).text)
        self.assertIn(f'{export}?format=pdf', self.client.get(path).text)
        for option in ("pdf", "xml", "html"):
            self.assertIn(f'<option value="{option}">', result.text)
        for extension, content_type in (("pdf", "application/pdf"), ("xml", "application/xml"), ("html", "text/html")):
            downloaded = self.client.get(export, params={"format": extension})
            self.assertEqual(downloaded.status_code, 200, downloaded.text[:300])
            self.assertTrue(downloaded.headers["content-type"].startswith(content_type))
            self.assertEqual(downloaded.headers["content-disposition"],
                             f'attachment; filename="auditledger-oval-{report_id}.{extension}"')
            if extension == "pdf":
                self.assertTrue(downloaded.content.startswith(b"%PDF-"))
            elif extension == "html":
                self.assertIn("CVE-2099-0001", downloaded.text)
                self.assertIn("Отчёт OVAL", downloaded.text)
                self.assertIn("Недостаточно данных", downloaded.text)
                self.assertNotIn('<link rel="stylesheet"', downloaded.text)
            else:
                xml = fromstring(downloaded.content)
                self.assertEqual(xml.tag, "auditledger_node_report")
                self.assertEqual(xml.findtext("./metadata/asset"), "192.0.2.15")
                self.assertEqual(xml.find("./counts").get("total"), "8")
                self.assertEqual(len(xml.findall("./results/result")), 6)
                self.assertIsNotNone(xml.find("./results/result/reference[@id='CVE-2099-0001']"))
        self.assertEqual(self.client.get(export, params={"format": "csv"}).status_code, 422)
        wrong_node = self.client.get(path + "?asset=192.0.2.16")
        self.assertNotIn("Windows OVAL", wrong_node.text)

        with connect() as db:
            counts = db.execute("SELECT count(*) AS n FROM oval_reports WHERE project_id=%s",
                                (self.project,)).fetchone()
            self.assertEqual(counts["n"], 1)
            auth_report = db.execute("""
                SELECT inventory FROM applicability_reports WHERE project_id=%s AND asset='192.0.2.16'
            """, (self.project,)).fetchone()["inventory"]
            self.assertEqual(auth_report["method"], "authenticated_export")
            self.assertEqual(auth_report["import_source"]["id"], "linux-json")

        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            self.assertEqual(reader.get(again.headers["location"]).status_code, 200)
            self.assertEqual(reader.get(export, params={"format": "xml"}).status_code, 200)
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.post(path + "/pull", data={**data, "csrf": csrf}).status_code, 403)

        linux_oval = OVAL_XML.replace(b"Test Windows", b"Test Linux")
        upload = self.client.post(path, data={"csrf": self.csrf, "asset": "2001:0db8::12", "platform": "linux"},
                                  files={"report": ("result.xml", linux_oval)})
        self.assertEqual(upload.status_code, 303, upload.text)
        self.assertIn("2001:db8::12", self.client.get(upload.headers["location"]).text)
        with httpx.Client(base_url=self.base, trust_env=False) as outsider:
            self.login(outsider, "outsider")
            other = path.replace(str(self.project), str(self.other))
            self.assertEqual(outsider.get(again.headers["location"].replace(str(self.project), str(self.other))).status_code, 404)
            for endpoint in (export, export.replace(str(self.project), str(self.other))):
                self.assertEqual(outsider.get(endpoint, params={"format": "xml"}).status_code, 404)
            csrf = outsider.get("/api/v1/session").json()["csrf"]
            self.assertEqual(outsider.post(other + "/pull", data={"csrf": csrf, "source_id": "win-oval"}).status_code, 404)

        profiles.extend(profile(f"large-{index}", f"192.0.2.{index}", root / "missing-from-node.xml",
                                f"Дополнительный узел {index}") for index in range(60, 70))
        self.node_manifest.write_text(json.dumps({"sources": profiles}), encoding="utf-8")
        wide = self.client.post(path + "/pull", data={"csrf": self.csrf, "scope": "192.0.2.60-192.0.2.69"},
                                timeout=25)
        self.assertEqual(wide.status_code, 200, wide.text)
        self.assertEqual(wide.text.count("Выгрузка отсутствует"), 10)

    def test_node_reports_compare_saved_reports_with_provenance(self):
        path = f"/projects/{self.project}/network/node-reports"

        def upload(data, asset="192.0.2.250"):
            response = self.client.post(path, data={"csrf": self.csrf, "asset": asset, "platform": "windows"},
                                        files={"report": ("oval.xml", data, "application/xml")})
            self.assertEqual(response.status_code, 303, response.text)
            return httpx.URL(response.headers["location"]).params["report_id"]

        before = upload(OVAL_XML)
        new = OVAL_XML.replace(b'version="3" result="true"', b'version="3" result="false"')
        new = new.replace(b'def:2" version="1" class="vulnerability" result="false"',
                          b'def:2" version="1" class="vulnerability" result="true"')
        after = upload(new)
        self.assertIn(f'value="{before}"', self.client.get(path, params={"report_id": after}).text)
        address = path + "/compare"
        params = {"report_id": after, "baseline_id": before}
        response = self.client.get(address, params=params)
        self.assertEqual(response.status_code, 200, response.text)
        for label in ("Появилось", "Устранено", "Недостаточно данных", "CVE-2099-0001", "SHA-256"):
            self.assertIn(label, response.text)
        filtered = self.client.get(address, params={**params, "status": "resolved"})
        self.assertIn("oval:example:def:1", filtered.text)
        self.assertNotIn("oval:example:def:2", filtered.text)
        self.assertEqual(self.client.get(address, params={**params, "page": 2}).status_code, 404)
        self.assertEqual(self.client.get(address, params={**params, "baseline_id": after}).status_code, 422)
        other_host = upload(new, asset="192.0.2.251")
        self.assertEqual(self.client.get(address, params={**params, "baseline_id": other_host}).status_code, 422)
        renamed = upload(new.replace(b"windows-lab.example", b"different-lab.example"))
        self.assertEqual(self.client.get(address, params={**params, "baseline_id": renamed}).status_code, 422)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            self.assertEqual(reader.get(address, params=params).status_code, 200)
            foreign = address.replace(str(self.project), str(self.other))
            self.assertEqual(reader.get(foreign, params=params).status_code, 404)

    def test_node_reports_recorded_oval_saved_with_evidence(self):
        from xml.etree.ElementTree import tostring

        path = f"/projects/{self.project}/network/node-reports"
        root = Path(self.logs.name)
        prior = self.node_manifest.read_bytes()
        windows = altex_fixture("file", "version", "3.10", "3.9", datatype=None, operation="less than",
                                definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        sources = []
        for platform, inputs, address in (
            ("linux", altex_fixture(), "192.0.2.150"),
            ("windows", windows, "192.0.2.151"),
        ):
            facts, definitions = inputs
            facts_file = root / f"{platform}-recorded-facts.xml"
            definitions_file = root / f"{platform}-recorded-definitions.xml"
            facts_file.write_bytes(tostring(facts))
            definitions_file.write_bytes(tostring(definitions))
            sources.append({"id": f"{platform}-recorded", "project_id": str(self.project),
                            "name": f"{platform} OVAL test", "asset": address, "format": "oval-syschar",
                            "platform": platform, "path": str(facts_file), "definitions": str(definitions_file)})
        self.node_manifest.write_text(json.dumps({"sources": sources}), encoding="utf-8")
        try:
            with patch.object(oval_evaluator.shutil, "which", return_value=None):
                for source, engine in zip(sources, ("AuditLedger ALTEX", "AuditLedger Windows OVAL")):
                    preview = self.client.post(path + "/coverage",
                                               data={"csrf": self.csrf, "source_id": source["id"]})
                    self.assertEqual(preview.status_code, 200, preview.text)
                    self.assertIn("Покрытие до оценки", preview.text)
                    result = self.client.post(path + "/pull", data={"csrf": self.csrf, "source_id": source["id"]})
                    self.assertEqual(result.status_code, 303, result.text)
                    report = self.client.get(result.headers["location"])
                    self.assertEqual(report.status_code, 200, report.text)
                    for value in (engine, "Условие уязвимости выполнено", "CVE-2099-0001",
                                  "Сравнение со значением из снимка"):
                        self.assertIn(value, report.text)
        finally:
            self.node_manifest.write_bytes(prior)

    def test_node_reports_targeted_windows_preserves_original_and_rechecks_pinned_source(self):
        from fastapi.testclient import TestClient
        from xml.etree.ElementTree import tostring

        from auditledger.app import application
        from auditledger import oval_windows_facts
        from test_oval_windows_facts import DEFINITION, IDENTITY, windows_fixture

        root = Path(self.logs.name)
        path = f"/projects/{self.project}/network/node-reports"
        facts_file = root / "windows-targeted-facts.xml"
        definitions_file = root / "windows-targeted-rules.xml"
        groups = root / "windows-targeted-groups.json"
        facts, definitions = windows_fixture()
        facts_file.write_bytes(tostring(facts))
        definitions_file.write_bytes(tostring(definitions))
        groups.write_text(json.dumps({"groups": [{"id": "exact-windows", "project_id": str(self.project),
            "name": "Windows Test", "networks": ["192.0.2.155/32"], "windows": {"username": "AuditLedger",
            "dns_suffixes": ["corp.example"], "transport": "ssh", "identity_file": str(root / "test.key"),
            "known_hosts": str(root / "known_hosts")}}]}), encoding="utf-8")
        source = {"id": "windowstargeted", "project_id": str(self.project), "name": "Windows OVAL fixture",
                  "asset": "192.0.2.155", "format": "oval-syschar", "platform": "windows",
                  "path": str(facts_file), "definitions": str(definitions_file)}
        prior = self.node_manifest.read_bytes()
        self.node_manifest.write_text(json.dumps({"sources": [source]}), encoding="utf-8")
        try:
            imported = self.client.post(path + "/pull", data={"csrf": self.csrf, "source_id": source["id"]}, timeout=20)
            self.assertEqual(imported.status_code, 303, imported.text)
            source_report = imported.headers["location"].split("report_id=", 1)[1]
            target = f"{path}/{source_report}/targeted"
            observations = {"identity": IDENTITY, "facts": [{"id": 0, "status": "complete", "value": "10.0.19045.2006"}]}
            environment = {"AUDIT_NODE_SOURCES_FILE": str(self.node_manifest), "AUDIT_MANAGED_INVENTORY_FILE": str(groups)}
            with patch.dict(os.environ, environment), patch.object(oval_windows_facts, "reader") as mock_reader, \
                    TestClient(application, base_url=self.base, cookies=self.client.cookies, follow_redirects=False) as client:
                mock_reader.return_value.return_value = observations
                self.assertIn("Точечная проверка Windows", client.get(imported.headers["location"]).text)
                form = {"csrf": self.csrf, "definition_id": DEFINITION, "group_id": "exact-windows"}
                self.assertEqual(client.post(target, data={**form, "group_id": "missing"}).status_code, 422)
                mock_reader.assert_not_called()
                checked = client.post(target, data=form)
                self.assertEqual(checked.status_code, 303, checked.text)
                mock_reader.assert_called_once()
                updated = client.get(checked.headers["location"]).text
                self.assertIn("Собрано 1 из 1 дополнительных фактов", updated)
                self.assertIn("Условие уязвимости выполнено", updated)
                self.assertIn("Недостаточно данных", client.get(imported.headers["location"]).text)
                facts_file.write_bytes(tostring(facts) + b"\n")
                self.assertEqual(client.post(target, data=form).status_code, 422)
                mock_reader.assert_called_once()
        finally:
            self.node_manifest.write_bytes(prior)

    def test_node_reports_collection_loads_nodes_without_per_host_settings(self):
        first = f"/projects/{self.project}/network"
        path = first + "/node-reports"
        root = Path(self.logs.name) / "fleet"
        root.mkdir()
        (root / "v4-192.0.2.120.windows.oval-results.xml").write_bytes(OVAL_XML)
        (root / "v4-192.0.2.121.linux.oval-syschar.xml").write_bytes(SYSCHAR)
        (root / "v4-198.51.100.7.windows.oval-results.xml").write_bytes(OVAL_XML)
        facts = self.client.get(first + "/applicability/example").json()
        facts.update(asset="192.0.2.122", method="local_snapshot")
        (root / "v4-192.0.2.122.linux.inventory.json").write_text(json.dumps(facts), encoding="utf-8")
        configs = [
            {"project_id": str(self.project), "id": "fleet", "name": "Группа узлов", "path": str(root)},
            {"project_id": str(self.project), "id": "missing", "name": "Недоступная группа",
             "path": str(root / "unavailable")},
        ]
        self.node_manifest.write_text(json.dumps({"collections": configs}), encoding="utf-8")
        scope = "192.0.2.120–192.0.2.122"
        selected = self.client.get(path, params={"scope": scope})
        self.assertEqual(selected.status_code, 200, selected.text)
        for value in ("192.0.2.120", "192.0.2.121", "192.0.2.122", "Недоступная группа"):
            self.assertIn(value, selected.text)
        self.assertNotIn("198.51.100.7", selected.text)
        results = self.client.post(path + "/pull", data={"scope": scope, "csrf": self.csrf}, timeout=20)
        self.assertEqual(results.status_code, 200, results.text)
        self.assertEqual(results.text.count("Открыть отчёт"), 2)
        self.assertIn("не заданы определения OVAL", results.text)
        with connect() as db:
            self.assertEqual(db.execute("SELECT count(*) AS n FROM oval_reports WHERE project_id=%s AND asset=%s",
                                        (self.project, "192.0.2.120")).fetchone()["n"], 1)
            self.assertEqual(db.execute("""
                SELECT count(*) AS n FROM applicability_reports WHERE project_id=%s AND asset=%s
                """, (self.project, "192.0.2.122")).fetchone()["n"], 1)
        self.node_manifest.write_text('{"sources":[]}', encoding="utf-8")

    def test_topology_roles_zeek_and_project_overrides(self):
        network = f"/projects/{self.project}/network"
        for source, data in (("nmap", NMAP_TYPED), ("zeek-conn", ZEEK_JSONL), ("osquery", OSQUERY_JSON)):
            result = self.client.post(network, data={"csrf": self.csrf, "source": source},
                                      files={"report": ("network-report", data)})
            self.assertEqual(result.status_code, 303, result.text)
        topology = network + "/topology"
        result = self.client.get(topology)
        self.assertEqual(result.status_code, 200, result.text)
        for item in ("ПК", "Сервер", "Коммутатор", "Межсетевой экран", "Zeek conn.log", "записи 2"):
            self.assertIn(item, result.text)
        overview = self.client.get(f"/projects/{self.project}")
        self.assertEqual(overview.status_code, 200)
        self.assertIn("Карта сети", overview.text)
        self.assertIn(f'{topology}#node-', overview.text)
        self.assertIn(f'{network}/node-reports', overview.text)
        form = {"address": "192.0.2.10", "role": "server", "csrf": self.csrf}
        self.assertEqual(self.client.post(topology + "/role", data={**form, "csrf": "wrong"}).status_code, 403)
        self.assertEqual(self.client.post(topology + "/role", data=form).status_code, 303)
        result = self.client.get(topology)
        self.assertIn("192.0.2.10 · Сервер", result.text)
        self.assertIn("Задан в проекте", result.text)
        self.assertEqual(self.client.post(topology + "/role", data={**form, "role": "auto"}).status_code, 303)
        self.assertIn("192.0.2.10 · ПК", self.client.get(topology).text)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.post(topology + "/role", data={**form, "csrf": csrf}).status_code, 403)

    def test_applicability_save_partial_report_and_project_access(self):
        path = f"/projects/{self.project}/network/applicability"
        example = self.client.get(path + "/example")
        self.assertEqual(example.status_code, 200)
        inventory = example.json()
        inventory.update(asset="2001:0db8::20", completeness="partial", collection_detail="Неполный лабораторный снимок")
        catalog_check = json.loads(json.dumps(inventory["checks"][0]))
        catalog_check["rule"] = None
        inventory["checks"].append(catalog_check)
        data = {"csrf": self.csrf}
        files = {"report": ("inventory.json", json.dumps(inventory).encode())}
        result = self.client.post(path, data=data, files=files)
        self.assertEqual(result.status_code, 303, result.text)
        report_path = result.headers["location"]
        result = self.client.get(report_path)
        self.assertEqual(result.status_code, 200, result.text)
        for item in ("2001:db8::20", "Применима по фактам", "Недостаточно данных", "Неполный лабораторный снимок"):
            self.assertIn(item, result.text)
        self.assertIn("2001:db8::20", self.client.get(path + "?asset=2001:db8::20").text)
        self.assertIn("Сохранённых отчётов пока нет", self.client.get(path + "?asset=2001:db8::21").text)
        self.assertEqual(self.client.get(report_path.replace(str(self.project), str(self.other))).status_code, 404)
        self.assertEqual(self.client.post(path, data={"csrf": "wrong"}, files=files).status_code, 403)
        result = self.client.post(path, data=data, files={"report": ("inventory.json", b'{"checks":[{}]}')})
        self.assertEqual(result.status_code, 422)
        for outcome, status in (("affected", "Применима по фактам"), ("patched", "Условия не выполнены"),
                                ("incomplete", "Недостаточно данных")):
            self.assertIn(status, self.client.get(path + "?scenario=" + outcome).text)
        with httpx.Client(base_url=self.base, trust_env=False) as reader:
            self.login(reader, "reader")
            self.assertEqual(reader.get(report_path).status_code, 200)
            csrf = reader.get("/api/v1/session").json()["csrf"]
            self.assertEqual(reader.post(path, data={"csrf": csrf}, files=files).status_code, 403)
        with connect() as db:
            row = db.execute("""
                SELECT r.results, r.input_sha256 FROM applicability_reports AS r
                JOIN audit_events AS a ON a.object_id = r.id
                WHERE r.id = %s AND a.event = 'applicability_report_created'
            """, (report_path.split("report_id=")[1],)).fetchone()
            self.assertEqual([decision["status"] for decision in row["results"]], ["affected", "unknown"])
            self.assertEqual(len(row["input_sha256"]), 64)

    def test_02_fencing_recovery_and_cancel(self):
        run = self.synthetic_run("public-firewall-unreadable")
        old = self.worker_call("lease", "old-worker").json()["job"]
        self.assertEqual(old["run_id"], run)
        with connect() as db:
            db.execute("UPDATE tasks SET lease_until = now() - interval '1 second' WHERE run_id = %s", (run,))
        scheduler = self.spawn("scheduler", [sys.executable, "-m", "auditledger", "scheduler"])
        try:
            url = f"/api/v1/projects/{self.training_project}/runs/{run}"
            until(lambda: self.client.get(url).json()["status"] == "queued")
        finally:
            self.stop(scheduler)
        new = self.worker_call("lease", "new-worker").json()["job"]
        self.assertEqual(new["run_id"], run)
        self.assertGreater(new["fencing_token"], old["fencing_token"])
        stale = self.worker_call(f"runs/{run}/complete", "old-worker",
                                 fencing_token=old["fencing_token"], results=[])
        self.assertEqual(stale.status_code, 409)
        cancelled = self.client.post(url + "/cancel", headers=self.auth_headers)
        self.assertEqual(cancelled.json()["status"], "cancel_requested")
        current = self.worker_call(f"runs/{run}/heartbeat", "new-worker", fencing_token=new["fencing_token"])
        self.assertEqual(current.json(), {"cancel": True})
        args = {"fencing_token": new["fencing_token"], "results": []}
        for _ in range(2):
            self.assertEqual(self.worker_call(f"runs/{run}/complete", "new-worker", **args).json(),
                             {"status": "cancelled"})
        states = [item["state"] for item in self.client.get(url).json()["attempts"]]
        self.assertEqual(states, ["expired", "cancelled"])
        waiting = self.synthetic_run("baseline")
        url = f"/api/v1/projects/{self.training_project}/runs/{waiting}/cancel"
        self.assertEqual(self.client.post(url, headers=self.auth_headers).json()["status"], "cancelled")
        reassessment = self.client.post(url.removesuffix("/cancel") + "/reassess", headers=self.auth_headers)
        self.assertEqual(reassessment.status_code, 201)
        related = f"/api/v1/projects/{self.training_project}/runs/{reassessment.json()['id']}"
        first, second = self.client.get(url.removesuffix("/cancel")).json(), self.client.get(related).json()
        self.assertEqual(second["operation"], "reassessment")
        self.assertEqual(second["origin_run_id"], waiting)
        self.assertEqual(second["snapshot_id"], first["snapshot_id"])
        self.assertEqual(second["captured_at"], first["captured_at"])
        self.assertEqual(self.client.post(related + "/cancel", headers=self.auth_headers).json()["status"], "cancelled")

    def test_03_offline_import_idempotency_and_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bdu.zip"
            catalog.write_package(path, "bdu", "selection", [("vul.xml", bdu.URL, BDU_SYNTHETIC)])
            publish = catalog.publish

            def publish_with_timeout_check(db, package, source):
                self.assertEqual(db.execute("SHOW statement_timeout").fetchone()["statement_timeout"], "15min")
                self.assertEqual(db.execute("SHOW lock_timeout").fetchone()["lock_timeout"], "5s")
                return publish(db, package, source)

            with patch.object(catalog, "publish", side_effect=publish_with_timeout_check):
                first = catalog.update("bdu", path)
            with connect() as db:
                self.assertEqual(db.execute("SHOW statement_timeout").fetchone()["statement_timeout"], "15s")
            duplicate = catalog.update("bdu", path)
            self.assertTrue(duplicate["duplicate"])
            self.assertEqual(duplicate["revision"], first["revision"])
            catalog.write_package(path, "bdu", "selection", [
                ("vul.xml", bdu.URL, BDU_SYNTHETIC.replace(b"Synthetic test only", b"Synthetic edit")),
            ])
            changed = catalog.update("bdu", path)
            self.assertEqual(changed["changed"], 1)
            comparison = self.client.get("/catalog/compare", params={
                "source": "bdu", "baseline": first["revision"], "current": changed["revision"]})
            self.assertEqual(comparison.status_code, 200, comparison.text)
            self.assertIn("Изменились · 1", comparison.text)
            catalog.write_package(path, "bdu", "selection", [
                ("vul.xml", bdu.URL, BDU_SYNTHETIC.replace(b'count="1"', b'count="99"')),
            ])
            with self.assertRaises(CatalogError):
                catalog.update("bdu", path)
            old = self.client.get("/api/v1/catalog?source=bdu").json()
            self.assertEqual(old["source"]["active_revision"], changed["revision"])
            self.assertIsNotNone(old["source"]["last_error"])
            catalog.rollback("bdu", first["revision"])
            current = self.client.get("/api/v1/catalog?source=bdu").json()
            self.assertEqual(current["source"]["active_revision"], first["revision"])
            self.assertEqual(len(current["records"]), 1)
            original = self.client.get(f"/api/v1/catalog/{first['revision']}/document?name=vul.xml")
            self.assertEqual(original.content, BDU_SYNTHETIC)
            self.assertTrue(original.headers["content-disposition"].startswith("attachment;"))

    @unittest.skipUnless(os.getenv("AUDIT_REAL_SOURCE_SAMPLES"), "real source sample directory is optional")
    def test_035_primary_sources_publish_offline(self):
        base = Path(os.environ["AUDIT_REAL_SOURCE_SAMPLES"])
        inputs = {
            "bda": [(n, url, base / ("bda-" + n)) for n, url in bda.CARDS.items()],
            "cve": [(n, url, base / "cve-record.json") for n, url in cve.SAMPLE_URLS.items()],
        }
        for source, (endpoint, *_) in nvd.FEEDS.items():
            files = catalog.official_urls(source)
            inputs[source] = [(n, url, base / f"nvd-{endpoint}.json") for n, url in files.items()]
        if (base / "bdu-selection.xml").exists():
            inputs["bdu"] = [("selection.xml", bdu.URL, base / "bdu-selection.xml")]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "catalog.zip"
            for source, files in inputs.items():
                catalog.write_package(path, source, "selection", [(n, u, f.read_bytes()) for n, u, f in files])
                result = catalog.update(source, path)
                self.assertGreaterEqual(result["records"], len(files))
                self.assertEqual(result["coverage"], "selection")
                response = self.client.get(f"/catalog?source={source}")
                self.assertEqual(response.status_code, 200)
                self.assertIn("Выборка", response.text)
            if "bdu" in inputs:
                response = self.client.get("/catalog", params={
                    "source": "bdu", "product": "Modicon Quantum", "version": "4.6", "platform": "PowerPC",
                    "since": "2016-07-07", "until": "2016-07-07", "severity": "critical",
                    "cwe": "CWE-259", "vector": "AV:N",
                })
                self.assertEqual(response.status_code, 200, response.text)
                self.assertIn("BDU:2014-00001", response.text)
                self.assertNotIn("BDU:2014-00002", response.text)

    @unittest.skipUnless(os.getenv("AUDIT_REAL_SOURCE_SAMPLES"), "real CVE Program starting record is optional")
    def test_036_cve_revision_history(self):
        source = Path(os.environ["AUDIT_REAL_SOURCE_SAMPLES"]) / "cve-record.json"
        published = json.loads(source.read_bytes())
        metadata = published["cveMetadata"]
        rejected = {
            "dataType": "CVE_RECORD", "dataVersion": published["dataVersion"],
            "cveMetadata": {"cveId": metadata["cveId"], "assignerOrgId": metadata["assignerOrgId"],
                            "state": "REJECTED", "dateRejected": "2026-01-01T01:01:00.000Z"},
            "containers": {"cna": {"providerMetadata": published["containers"]["cna"]["providerMetadata"],
                                   "rejectedReasons": [{"lang": "en", "value": "Synthetic regression test."}]}},
        }
        republished = json.loads(source.read_bytes())
        republished["containers"]["cna"]["title"] = "Synthetic republished record"
        republished["containers"]["cna"]["affected"] = [{
            "vendor": "Example Labs", "product": "ExampleServer", "platforms": ["windows"],
            "defaultStatus": "unaffected",
            "versions": [{"version": "2.4.0", "lessThan": "2.4.7", "versionType": "semver", "status": "affected"}],
        }, {
            "vendor": "Example Labs", "product": "OtherServer", "platforms": ["linux"],
            "versions": [{"version": "9.0.0", "status": "affected"}],
        }]
        name, url = next(iter(cve.SAMPLE_URLS.items()))
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / "cve.zip"
            revisions = []
            for content in (source.read_bytes(), json.dumps(rejected).encode(), json.dumps(republished).encode()):
                catalog.write_package(package, "cve", "selection", [(name, url, content)])
                revisions.append(catalog.update("cve", package)["revision"])
            observed = []
            for revision in revisions:
                data = self.client.get(f"/api/v1/catalog?source=cve&revision={revision}").json()
                observed.append(data["records"][0]["normalized"]["state"])
            self.assertEqual(observed, ["PUBLISHED", "REJECTED", "PUBLISHED"])
            page = self.client.get("/catalog", params={"source": "cve", "product": "ExampleServer", "version": "2.4.7"})
            self.assertIn("Synthetic republished record", page.text)
            mismatch = self.client.get("/catalog", params={"source": "cve", "product": "ExampleServer", "version": "9.0.0"})
            self.assertIn("По этим условиям записей нет.", mismatch.text)
            path = f"/projects/{self.project}/network/applicability"
            inventory = self.client.get(path + "/example").json()
            inventory["asset"] = "192.0.2.44"
            inventory["method"] = "manual_inventory"
            inventory["captured_at"] = "2025-01-01T00:00:00Z"
            check = inventory["checks"][0]
            check.update(reference=metadata["cveId"], rule=None)
            check["product"]["platform"] = "Windows"
            result = self.client.post(path, data={"csrf": self.csrf},
                                      files={"report": ("inventory.json", json.dumps(inventory).encode())})
            self.assertEqual(result.status_code, 303, result.text)
            saved = result.headers["location"]
            catalog.rollback("cve", revisions[0])
            view = self.client.get(saved)
            self.assertIn("Применима по фактам", view.text)
            self.assertIn(revisions[-1], view.text)
            details = f"/catalog/record/{revisions[-1]}"
            params = {"source": "cve", "identifier": metadata["cveId"]}
            record = self.client.get(details, params=params)
            self.assertEqual(record.status_code, 200, record.text)
            self.assertIn(inventory["asset"], record.text)
            deadline = {
                **params, "project": str(self.project), "report": saved.split("report_id=")[-1],
                "due": "2025-02-01", "note": "Повторная оценка продукта", "csrf": self.csrf,
            }
            with httpx.Client(base_url=self.base, trust_env=False) as outsider:
                token, _ = auth.login("outsider", self.password, "192.0.2.61")
                outsider.cookies.set(auth.COOKIE, token)
                self.assertNotIn(inventory["asset"], outsider.get(details, params=params).text)
                unauthorized = {**deadline, "csrf": outsider.get("/api/v1/session").json()["csrf"]}
                self.assertEqual(outsider.post(details + "/remediation", data=unauthorized).status_code, 404)
            with httpx.Client(base_url=self.base, trust_env=False) as reader:
                token, _ = auth.login("reader", self.password, "192.0.2.62")
                reader.cookies.set(auth.COOKIE, token)
                self.assertNotIn("Назначить срок", reader.get(details, params=params).text)
                forbidden = {**deadline, "csrf": reader.get("/api/v1/session").json()["csrf"]}
                self.assertEqual(reader.post(details + "/remediation", data=forbidden).status_code, 403)
            tracked = self.client.post(details + "/remediation", data=deadline)
            self.assertEqual(tracked.status_code, 303, tracked.text)
            self.assertIn("Просрочено", self.client.get(details, params=params).text)
            overview = f"/projects/{self.project}/network/remediation"
            self.assertIn(metadata["cveId"], self.client.get(overview).text)
            catalog.rollback("cve", revisions[-1])
            check["product"]["version"] = "2.4.7"
            for completeness, captured, expected in [
                ("complete", "2024-12-31T00:00:00Z", "Недостаточно данных"),
                ("partial", "2025-01-02T00:00:00Z", "Недостаточно данных"),
                ("complete", "2025-01-03T00:00:00Z", "Устранение подтверждено"),
            ]:
                inventory.update(captured_at=captured, completeness=completeness)
                inventory["collection_detail"] = "Часть сведений недоступна" if completeness == "partial" else None
                updated = self.client.post(path, data={"csrf": self.csrf},
                                           files={"report": ("inventory.json", json.dumps(inventory).encode())})
                self.assertEqual(updated.status_code, 303, updated.text)
                self.assertIn(expected, self.client.get(overview).text)

    @unittest.skipUnless(os.getenv("AUDIT_TEST_WORKER"), "build and set AUDIT_TEST_WORKER for real worker test")
    def test_04_real_worker_real_snapshot_through_ui(self):
        snapshot = collect.capture()
        response = self.client.post(f"/projects/{self.project}/assets",
                                    data={"csrf": self.csrf, "label": "=1+1"})
        self.assertEqual(response.status_code, 303)
        with connect() as db:
            asset = db.execute("SELECT id FROM assets WHERE project_id=%s AND label='=1+1'",
                               (self.project,)).fetchone()["id"]
        created = self.client.post(
            f"/projects/{self.project}/runs", data={"csrf": self.csrf, "asset_id": str(asset)},
            files={"snapshot": ("real.json", snapshot.model_dump_json().encode(), "application/json")},
        )
        self.assertEqual(created.status_code, 303, created.text)
        url = created.headers["location"]
        self.assertIn("queued", self.client.get(url).text)
        worker = self.spawn("worker", [os.environ["AUDIT_TEST_WORKER"], "serve"])
        try:
            def completed():
                if worker.poll() is not None:
                    raise AssertionError((Path(self.logs.name) / "worker.log").read_text(errors="replace"))
                result = self.client.get("/api/v1" + url).json()
                return result if result.get("status") in ("completed", "partial") else None

            run = until(completed)
            self.assertEqual(run["collector"], "auditledger-local/1")
            self.assertEqual(len(run["results"]), 5)
            self.assertTrue(any(row["evidence"] for row in run["results"]))
            self.assertIn("Результаты проверок", self.client.get(url).text)
            report = self.client.get("/api/v1" + url + "/report.csv")
            self.assertEqual(report.status_code, 200)
            self.assertIn("'=1+1", report.text)
            self.assertNotIn(self.token, report.text)
            self.assertNotIn(self.password, report.text)
            for scenario, expected in (("public-firewall-disabled", "detected"),
                                       ("public-firewall-unreadable", "unknown")):
                run_id = self.synthetic_run(scenario)
                uri = f"/api/v1/projects/{self.training_project}/runs/{run_id}"

                def evaluated():
                    result = self.client.get(uri).json()
                    return result if result.get("status") in ("completed", "partial") else None

                model = until(evaluated)
                self.assertEqual(model["collector"], "synthetic-test/1")
                item = next(row for row in model["results"] if row["rule_id"] == "WIN-FW-PUBLIC")
                self.assertEqual(item["status"], expected)
                self.assertEqual(item["evidence"] is not None, expected == "detected")
            linux_snapshot = os.getenv("AUDIT_LINUX_TEST_SNAPSHOT")
            if linux_snapshot:
                asset_id = self.asset(self.project, "Linux QEMU")
                queued = self.client.post(
                    f"/projects/{self.project}/runs", data={"csrf": self.csrf, "asset_id": asset_id},
                    files={"snapshot": ("linux.json", Path(linux_snapshot).read_bytes(), "application/json")},
                )
                self.assertEqual(queued.status_code, 303, queued.text)
                linux_url = "/api/v1" + queued.headers["location"]

                def linux_complete():
                    result = self.client.get(linux_url).json()
                    return result if result.get("status") in ("completed", "partial") else None

                linux = until(linux_complete)
                self.assertEqual(linux["platform"], "linux")
                results = {row["rule_id"]: row for row in linux["results"]}
                self.assertEqual(results["LINUX-ASLR"]["actual"], 2)
                self.assertEqual(results["LINUX-IP-FORWARD"]["actual"], 0)
                self.assertEqual(results["WIN-FW-PUBLIC"]["status"], "not_applicable")
        finally:
            self.stop(worker)
