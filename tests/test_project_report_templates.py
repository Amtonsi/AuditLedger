import json
import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, patch
from uuid import UUID
from xml.etree.ElementTree import fromstring

from reportlab.platypus import Paragraph

from auditledger import consolidation, managed_run_report, oval, pipeline_report, report_templates, task_compare, task_reports
from auditledger import task_comparison_export
from auditledger.sources.base import CatalogError
from test_oval import OVAL_XML


CV = {"id": "CVE-2099-0017", "product": "Example", "vendor": "Example Ltd", "scope": "application",
      "version": "1.2", "severity": "critical", "applicability": {"status": "confirmed"}}


def fstec_oval_report():
    raw = OVAL_XML.replace(
        b'</d:metadata></d:definition>',
        '<d:bdu><d:severity>Критический</d:severity></d:bdu></d:metadata></d:definition>'.encode(),
        1,
    )
    return oval.parse(raw)


def snapshot(identifier, report, revision="sha256:one", status="complete"):
    return {"id": UUID(int=identifier), "asset": "192.0.2.8", "hostname": "vm-8", "platform": "windows",
            "captured_at": datetime(2026, 11, 30, 10 + identifier, tzinfo=timezone.utc), "sha256": str(identifier) * 64,
            "origin_snapshot_id": None, "status": status, "report": {"host": "vm-8", "software": [],
                "audit": {"catalogs": {"cve": {"content_sha256": revision}}, **report}}}


class ReportTests(unittest.TestCase):
    def test_older_windows_facts_do_not_count_as_remediation(self):
        older = snapshot(1, {"vulnerability_matches": [CV]})
        newer = snapshot(2, {"applicability_review": [{**CV, "status": "not_applicable"}]})
        newer["report"]["facts_captured_at"] = "2026-11-29T12:00:00+00:00"
        self.assertEqual([row["status"] for row in task_compare.windows_changes(older, newer)], ["inconclusive"])

    def test_comparison_export_explains_absence_of_comparable_reports(self):
        run = {"id": UUID(int=1), "name": "Контроль", "created_at": datetime(2026, 11, 30, tzinfo=timezone.utc)}
        delta = {"paired": 0, "skipped": 2, "findings": [], "nodes": [], "oval": {}, "finding_count": 0,
                 "same_scope": True, "complete": True}
        expected = "В сохранённых данных нет сопоставимых пар снимков или отчётов."
        html = task_comparison_export.render(delta, run, run, "html")
        self.assertIn(expected, html)
        self.assertNotIn("изменений находок не обнаружено", html)
        with patch.object(task_comparison_export, "Paragraph", wraps=Paragraph) as paragraph:
            self.assertTrue(task_comparison_export.render(delta, run, run, "pdf").startswith(b"%PDF-"))
        self.assertTrue(any(expected in call.args[0] for call in paragraph.call_args_list))

    def test_windows_exchange_distinguishes_confirmed_uncertain_and_excluded_findings(self):
        report = snapshot(1, {
            "vulnerability_matches": [{**CV, "primary_bdu": {"id": "BDU:2099-00001"}}],
            "bdu_only": [{**CV, "id": "BDU:2099-00002", "applicability": {"status": "probable"}}],
            "applicability_review": [{**CV, "id": "CVE-2099-0018", "status": "not_applicable",
                                      "applicability": {"status": "not_applicable", "reason": "Вне диапазона"}}],
        })
        findings = consolidation.finding_rows(report, "windows-snapshot")
        self.assertEqual([row.status for row in findings], ["affected", "unknown", "not applicable"])
        self.assertEqual(findings[0].references, ["BDU:2099-00001", CV["id"]])
        self.assertEqual(findings[-1].detail, "Вне диапазона")

    def test_run_without_assessment_does_not_report_zero_findings(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        row = snapshot(1, {"catalog_status": "unavailable"})
        operation = {"id": UUID(int=10), "payload": {}, "finished_at": now, "result": {"managed_inventory": {
            "group": "Тест", "discovered": 1, "checked": 1, "scheduled": 1,
            "outcomes": [{key: row[key] for key in ("asset", "hostname", "status")}],
        }}}
        xml = fromstring(managed_run_report.render(operation, [row], "xml"))
        self.assertEqual(xml.findtext("./field[@name='Находок по узлам']"), "Нет данных")
        row["report"]["audit"]["catalog_status"] = "evaluated"
        xml = fromstring(managed_run_report.render(operation, [row], "xml"))
        self.assertEqual(xml.findtext("./field[@name='Находок по узлам']"), "0")

    def test_pipeline_export_keeps_source_warnings(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        warning = "Часть источников недоступна: <контрольный сегмент>"
        operation = {"id": UUID(int=10), "payload": {}, "started_at": now, "finished_at": now,
                     "result": {"counts": {}, "warnings": [warning]}}
        xml = fromstring(pipeline_report.render(operation, "xml"))
        self.assertEqual(xml.findtext("warning"), warning)
        self.assertIn("Часть источников недоступна: &lt;контрольный сегмент&gt;",
                      pipeline_report.render(operation, "html"))
        with patch.object(pipeline_report, "Paragraph", wraps=Paragraph) as paragraph:
            self.assertTrue(pipeline_report.render(operation, "pdf").startswith(b"%PDF-"))
        self.assertTrue(any("Часть источников недоступна" in call.args[0] for call in paragraph.call_args_list))

    def test_pipeline_oval_findings_use_catalog_severity_in_templates(self):
        project, report_id = UUID(int=11), UUID(int=12)
        asset = "192.0.2.8"
        db = Mock()
        report = fstec_oval_report()
        self.assertEqual(report["results"][0]["severity"], "Критический")
        db.execute.return_value.fetchall.return_value = [{"id": report_id, "asset": asset, "report": report}]
        operation = {"project_id": project, "result": {"outcomes": [{
            "asset": asset, "link": f"/projects/{project}/network/node-reports?report_id={report_id}",
        }]}}
        critical = report_templates.configuration("Критичные находки", ["critical"], ["findings"])
        unknown = report_templates.configuration("Без уровня", ["unknown"], ["findings"])
        self.assertEqual(task_reports.pipeline_findings(db, operation, critical),
                         [(asset, "CVE-2099-0001", "Illustrative device advisory", "Критический")])
        self.assertEqual(task_reports.pipeline_findings(db, operation, unknown), [])

    def test_managed_oval_template_keeps_critical_findings(self):
        row = {**snapshot(1, {}), "platform": "linux"}
        row["report"]["linux_oval"] = {**fstec_oval_report(), "profile": "test-oval"}
        operation = {"id": UUID(int=10), "project_id": UUID(int=11), "payload": {"name": "Аудит Linux"},
                     "finished_at": datetime(2026, 11, 30, tzinfo=timezone.utc), "result": {"managed_inventory": {
                         "group": "Тест", "discovered": 1, "checked": 1, "scheduled": 1,
                         "outcomes": [{key: row[key] for key in ("asset", "hostname", "status")}],
                     }}}
        critical = report_templates.configuration("Критичные находки", ["critical"], ["nodes", "findings"])
        html = managed_run_report.render(operation, [row], "html", template=critical)
        self.assertIn("CVE-2099-0001", html)
        self.assertIn('class="critical">Критический', html)
        summary = managed_run_report.summarize(operation, [row], critical)
        self.assertEqual(dict(summary["metrics"])["Находок по фильтру"], 1)
        self.assertTrue(managed_run_report.render(operation, [row], "pdf", template=critical).startswith(b"%PDF-"))

    def test_pipeline_export_orders_critical_findings_before_lower_severity(self):
        project, old_id, critical_id = (UUID(int=value) for value in (11, 12, 13))
        entries = (("192.0.2.8", old_id, "Низкий"), ("192.0.2.9", critical_id, "Критический"))
        db = Mock()
        db.execute.return_value.fetchall.return_value = [{
            "id": report_id, "asset": asset,
            "report": {"results": [{"id": "example-" + str(report_id.int), "severity": severity, "result": "true"}]},
        } for asset, report_id, severity in entries]
        outcomes = [{"asset": asset, "link": f"/projects/{project}/network/node-reports?report_id={report_id}"}
                    for asset, report_id, _ in entries]
        operation = {"project_id": project, "result": {"outcomes": outcomes}}
        template = report_templates.configuration("Все находки", [], ["findings"])
        rows = task_reports.pipeline_findings(db, operation, template)
        self.assertEqual([row[0] for row in rows], ["192.0.2.9", "192.0.2.8"])

    def test_managed_overview_prioritizes_critical_linux_oval_findings(self):
        linux = {**snapshot(1, {}), "platform": "linux", "asset": "192.0.2.9"}
        linux["report"]["linux_oval"] = {**fstec_oval_report(), "profile": "test-oval"}
        windows = snapshot(2, {"catalog_status": "evaluated", "vulnerability_matches": [
            {**CV, "severity": "high"}, {**CV, "id": "CVE-2099-0018", "severity": "high"},
        ]})
        rows = [windows, linux]
        operation = {"id": UUID(int=10), "payload": {}, "finished_at": linux["captured_at"],
                     "result": {"managed_inventory": {"group": "Тест", "discovered": 2, "checked": 2,
                         "scheduled": 2, "outcomes": [
                             {key: row[key] for key in ("asset", "hostname", "status")} for row in rows],
                     }}}
        xml = fromstring(managed_run_report.render(operation, rows, "xml"))
        nodes = xml.findall("node")
        self.assertEqual(nodes[0].get("asset"), linux["asset"])
        self.assertEqual(nodes[0].find("severity").get("critical"), "1")

    def test_report_counts_evaluated_linux_cpe_hosts(self):
        evaluated = {**snapshot(1, {}), "platform": "linux"}
        evaluated["report"]["linux_cpe"] = {"status": "evaluated", "findings": [{**CV, "status": "probable"}]}
        unavailable = {**snapshot(2, {}), "asset": "192.0.2.9", "platform": "linux"}
        unavailable["report"]["linux_cpe"] = {"status": "no_catalog"}
        rows = [evaluated, unavailable]
        operation = {"id": UUID(int=10), "project_id": UUID(int=11), "payload": {"name": "Аудит Linux"},
                     "finished_at": datetime(2026, 11, 30, tzinfo=timezone.utc), "result": {"managed_inventory": {
                         "group": "Тест", "discovered": 2, "checked": 2, "scheduled": 2,
                         "outcomes": [{key: row[key] for key in ("asset", "hostname", "status")} for row in rows],
                     }}}
        xml = fromstring(managed_run_report.render(operation, rows, "xml"))
        self.assertEqual(xml.find("./field[@name='Оценено узлов']").text, "1")
        self.assertEqual(xml.find("./node[@asset='192.0.2.8']/evaluation").text, "Сопоставление CPE · вероятных 1")
        self.assertEqual(xml.find("./node[@asset='192.0.2.9']/evaluation").text, "Без оценки")

    def test_reports_preserve_partial_service_metadata(self):
        name = "UPS <lab> & warehouse"
        operation = {"id": UUID(int=10), "project_id": UUID(int=11), "payload": {"name": "Аудит стенда"},
                     "finished_at": datetime(2026, 11, 30, tzinfo=timezone.utc), "result": {"managed_inventory": {
                         "group": "Тест", "discovered": 0, "checked": 1, "scheduled": 1, "outcomes": [],
                         "services": [
                             {"asset": "192.0.2.8", "kind": "snmpv3", "status": "partial", "port": 161,
                              "facts": {"name": name, "object_id": "1.3.6.1.4.1.424242"}},
                             {"asset": "192.0.2.9", "kind": "odbc", "status": "timeout"},
                             {"asset": "192.0.2.10", "kind": "snmpv1", "status": "complete", "port": 161,
                              "facts": {"name": "Legacy printer"}},
                             {"asset": "192.0.2.11", "kind": "snmpv2c", "status": "unavailable", "port": 161},
                         ],
                     }}}
        with self.subTest(format="xml"):
            xml = fromstring(managed_run_report.render(operation, [], "xml"))
            service = xml.find("./service[@kind='snmpv3']")
            self.assertEqual(service.get("status"), "partial")
            self.assertEqual(service.findtext("./fact[@name='name']"), name)
            self.assertEqual(service.findtext("./fact[@name='object_id']"), "1.3.6.1.4.1.424242")
            legacy = xml.find("./service[@kind='snmpv1']")
            self.assertEqual(legacy.get("status"), "complete")
            self.assertEqual(legacy.findtext("./fact[@name='name']"), "Legacy printer")
            self.assertEqual(xml.find("./service[@kind='snmpv2c']").get("status"), "unavailable")
        with self.subTest(format="html"):
            html = managed_run_report.render(operation, [], "html")
            self.assertIn("Собрано частично", html)
            self.assertIn("UPS &lt;lab&gt; &amp; warehouse", html)
            self.assertIn("Истекло время сбора", html)
            self.assertIn("Legacy printer", html)
            for label in ("SNMPv1", "SNMPv2c", "SNMPv3"):
                self.assertIn(label, html)
        with self.subTest(format="pdf"):
            paragraphs = []

            class RecordedParagraph(Paragraph):
                def __init__(self, content, *args, **kwargs):
                    super().__init__(content, *args, **kwargs)
                    paragraphs.append(self.getPlainText())

            with patch.object(managed_run_report, "Paragraph", RecordedParagraph):
                pdf = managed_run_report.render(operation, [], "pdf")
            self.assertTrue(pdf.startswith(b"%PDF-"))
            self.assertTrue(any(name in paragraph for paragraph in paragraphs))
            for label in ("SNMPv1", "SNMPv2c", "SNMPv3"):
                self.assertTrue(any(label in paragraph for paragraph in paragraphs), label)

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
