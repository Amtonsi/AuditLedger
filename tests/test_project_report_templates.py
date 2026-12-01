import json
import unittest
from datetime import datetime, timezone
from unittest.mock import Mock
from uuid import UUID
from xml.etree.ElementTree import fromstring

from auditledger import managed_run_report, report_templates, task_compare
from auditledger.sources.base import CatalogError


CV = {"id": "CVE-2099-0017", "product": "Example", "vendor": "Example Ltd", "scope": "application",
      "version": "1.2", "severity": "critical", "applicability": {"status": "confirmed"}}


def snapshot(identifier, report, revision="sha256:one", status="complete"):
    return {"id": UUID(int=identifier), "asset": "192.0.2.8", "hostname": "vm-8", "platform": "windows",
            "captured_at": datetime(2026, 11, 30, 10 + identifier, tzinfo=timezone.utc), "sha256": str(identifier) * 64,
            "origin_snapshot_id": None, "status": status, "report": {"host": "vm-8", "software": [],
                "audit": {"catalogs": {"cve": {"content_sha256": revision}}, **report}}}


class ReportTests(unittest.TestCase):
    def test_standard_report_includes_every_saved_node_and_snapshot(self):
        first = {**snapshot(1, {}), "transport": "rpc", "identity": "Auditor"}
        first["report"]["audit"]["sections"] = {"services": {"status": "partial",
            "value": {"entries": [{"name": "RegistryOnlyService", "startup": "Auto"}]}}}
        second = {**snapshot(2, {}), "asset": "192.0.2.9", "hostname": "vm-9",
                  "transport": "winrm", "identity": "Auditor"}
        second["report"]["fixture_detail"] = {"example": ["cодержимое снимка", None, 23]}
        operation = {"id": UUID(int=10), "project_id": UUID(int=11), "payload": {"name": "Аудит стенда"},
                     "finished_at": datetime(2026, 11, 30, tzinfo=timezone.utc), "result": {"managed_inventory": {
                         "group": "Тест", "discovered": 2, "checked": 2, "scheduled": 2,
                         "outcomes": [{"asset": row["asset"], "hostname": row["hostname"], "status": "complete"}
                                      for row in (first, second)],
                     }}}
        rows = [first, second]
        html = managed_run_report.render(operation, rows, "html")
        self.assertIn("Полные отчёты узлов", html)
        self.assertEqual(html.count("srcdoc="), 2)
        for row in rows:
            self.assertIn(f'href="#snapshot-{row["id"]}"', html)
        xml = fromstring(managed_run_report.render(operation, rows, "xml"))
        for row in rows:
            document = xml.find(f"./node[@asset='{row['asset']}']/snapshot")
            self.assertEqual(document.get("id"), str(row["id"]))
            self.assertEqual(document.get("transport"), row["transport"])
            self.assertEqual(json.loads(document.text), row["report"])
        pdf = managed_run_report.render(operation, rows, "pdf")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(pdf.count(b"/Type /Page"), 4)

    def test_report_filter_selects_recorded_findings_and_sections(self):
        template = report_templates.configuration("Критичные узлы", ["critical"], ["findings"])
        operation = {"id": UUID(int=10), "project_id": UUID(int=11), "payload": {"name": "Аудит стенда"},
                     "finished_at": datetime(2026, 11, 30, tzinfo=timezone.utc), "result": {"managed_inventory": {
                         "group": "Тест", "discovered": 1, "checked": 1, "scheduled": 1,
                         "outcomes": [{"asset": "192.0.2.8", "hostname": "vm-8", "status": "complete"}],
                         "catalogs": {"cve": {"revision_label": "Недавняя"}},
                     }}}
        rows = [snapshot(1, {"catalog_status": "evaluated", "vulnerability_matches": [
            CV, {**CV, "id": "CVE-2099-0018", "severity": "medium"},
        ]})]
        html = managed_run_report.render(operation, rows, "html", template=template)
        self.assertIn("CVE-2099-0017", html)
        self.assertIn("Критичные узлы", html)
        self.assertNotIn("CVE-2099-0018", html)
        self.assertNotIn("Редакции каталогов", html)
        self.assertTrue(managed_run_report.render(operation, rows, "pdf", template=template).startswith(b"%PDF-"))
        with self.assertRaises(CatalogError):
            report_templates.configuration("Шаблон", ["bogus"], ["findings"])

    def test_compare_windows_demands_current_evidence_for_resolution(self):
        before = snapshot(1, {"vulnerability_matches": [CV]})
        current = snapshot(2, {"applicability_review": [{**CV, "version": "1.3", "status": "not_applicable",
                                                         "reason": "Записана исправленная версия"}]})
        rows = list(task_compare.windows_changes(before, current))
        self.assertEqual([(row["status"], row["reason"]) for row in rows],
                         [("resolved", "Записана исправленная версия")])
        no_access = list(task_compare.windows_changes(before, None))
        self.assertEqual([(row["status"], row["reason"]) for row in no_access],
                         [("inconclusive", task_compare.MANAGED_REASONS["unavailable"])])
        changed = snapshot(2, current["report"]["audit"] | {"catalogs": {"cve": {"content_sha256": "two"}}})
        rows = list(task_compare.windows_changes(before, changed))
        self.assertEqual(rows[0]["status"], "inconclusive")
        self.assertEqual(rows[0]["reason"], task_compare.MANAGED_REASONS["catalogs"])
        missing = list(task_compare.windows_changes(before, snapshot(2, {"catalog_status": "evaluated"})))
        self.assertEqual(missing[0]["status"], "inconclusive")

    def test_compare_windows_installed_fact_provenance(self):
        before = snapshot(1, {"applicability_review": [{**CV, "version": "1.1", "status": "not_applicable"}]})
        current = snapshot(2, {"vulnerability_matches": [CV]})
        introduced, = task_compare.windows_changes(before, current)
        self.assertEqual(introduced["status"], "introduced")
        self.assertEqual(introduced["before_version"], "1.1")
        self.assertEqual(introduced["after_version"], "1.2")
        self.assertEqual(introduced["before_provenance"]["sha256"], "1" * 64)
        self.assertEqual(introduced["after_provenance"]["sha256"], "2" * 64)

    def test_linux_cpe_matches_remain_inconclusive_in_comparison(self):
        first = {**snapshot(1, {}), "platform": "linux"}
        second = {**snapshot(2, {}), "platform": "linux"}
        first["report"]["linux_cpe"] = {"revision": "nvd-date", "cpe": "cpe:2.3:o:vendor:distro:9:*:*:*:*:*:*:*",
                                         "findings": [{"id": "CVE-2099-0041", "status": "probable"}]}
        row, = task_compare.linux_changes(first, second)
        self.assertEqual(row["status"], "inconclusive")
        self.assertEqual(row["before_provenance"]["revisions"]["nvd-cve"], "nvd-date")
        self.assertEqual(row["id"], "CVE-2099-0041")

    def test_missing_later_oval_report_exposes_prior_finding_for_recheck(self):
        project, task, report = (UUID(int=n) for n in (9, 10, 11))
        policy = {"mode": "pipeline", "scope": "192.0.2.8", "platform": "windows"}
        asset = "192.0.2.8"
        old, new = ({"id": UUID(int=n), "task_id": task, "payload": policy,
                    "created_at": datetime(2026, 11, 30, n, tzinfo=timezone.utc),
                    "result": {"known": 1, "received": 1 if n == 1 else 0,
                               "outcomes": [{"asset": asset, "source": "Отчёт OVAL", "source_key": "fixture",
                                             "link": f"/projects/{project}/network/node-reports?report_id={report}" if n == 1 else ""}]}}
                    for n in (1, 2))
        db = Mock()
        db.execute.return_value.fetchall.return_value = [{"id": report, "asset": asset, "platform": "windows",
            "input_sha256": "f" * 64, "created_at": old["created_at"], "report": {"results": [
                {"id": "oval:fixture:def:1", "version": "1", "result": "true", "title": "Правило", "references": []},
            ]}}]
        delta = task_compare.compare(db, project, old, new)
        row, = delta["findings"]
        self.assertEqual(row["status"], "inconclusive")
        self.assertEqual(row["reason"], task_compare.MANAGED_REASONS["unavailable"])
        self.assertEqual(row["before_provenance"]["sha256"], "f" * 64)
