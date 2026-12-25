"""Render real Windows inventory pages using synthetic, local-only observations."""
from datetime import datetime, timezone
from html.parser import HTMLParser
from unittest import TestCase
from urllib.parse import urlencode

from jinja2 import Environment, PackageLoader, select_autoescape

from auditledger import managed_audit_report, managed_inventory, snapshot_supplement


def snapshot():
    private = "PRIVATE_REGISTRY_OBSERVATION"
    coverage = {
        "available": 9, "incomplete": 4, "missing": 2,
        "diagnostics": {
            "confirmed_absent": 6, "not_applicable": 1, "error": 2, "not_collected": 1, "partial": 1,
            "mentions_error": 1, "mentions_absence": 2, "gaps": {"registry": 4, "file": 2},
        },
        "examples": [{"id": private, "status": "incomplete"}],
    }
    report = {
        "platform": "windows", "host": "fixture", "os": "Windows", "software": [],
        "facts_captured_at": "2026-01-02T00:00:00Z", "warnings": ["windows_oval_incomplete"],
        "audit": {"sections": {"processes": {"status": "partial", "value": {"entries": []}}}},
        "collection": {"transport": "offline", "sections": {"processes": "partial"}},
        "registry_facts_inherited": True, "registry_facts_at": "2026-01-01T00:00:00Z",
        "registry_facts": {
            r"HKEY_LOCAL_MACHINE\Software\Fixture!PrivateValue": [
                {"status": "complete", "windows_view": "64_bit", "type": "reg_sz", "value": private},
                {"status": "absent", "windows_view": "32_bit"},
            ]
        },
        "windows_oval": {
            "counts": {"true": 1, "unknown": 1, "non_vulnerability": 2, "not evaluated": 1},
            "total": 5, "policy_results": [{"class": "patch", "result": "true"}],
            "results": [{"result": "true"}, {"result": "unknown"}, {"result": "not evaluated"},
                        {"class": "inventory", "result": "true"}],
            "evaluation": {
                "evaluated_at": "2026-01-03T00:00:00Z",
                "registry_views": [
                    {"windows_view": "64_bit", "present": 1, "absent": 0, "unavailable": 0},
                    {"windows_view": "32_bit", "present": 0, "absent": 1, "unavailable": 0},
                ],
                "parts": [{"profile": "fixture-profile", "rules_sha256": "a" * 64,
                           "reassigned_instances": 1, "coverage": coverage}],
            },
        },
    }
    return {
        "id": "s1", "operation_id": "op1", "asset": "192.0.2.7", "address": "192.0.2.7",
        "platform": "windows", "hostname": "fixture", "transport": "offline", "identity": "fixture",
        "captured_at": datetime(2026, 1, 4, tzinfo=timezone.utc), "report": report,
    }


def card(saved, *, native=True, encrypted=False, rows=(), **options):
    env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape(("html",)))
    return env.get_template("managed_inventory.html").render(
        project={"id": "example"}, request={"url": {"path": "/projects/example/network/managed-inventory"}},
        user=False, url_for=lambda name, path: "/static" + path, selected=saved, rows=rows, snapshot_sort="recent",
        report_encryption_required=lambda: encrypted, report_encryption_available=lambda: True,
        managed_native_exports=not native, can_reassess=False, can_manage_agents=False,
        software_sources=managed_inventory.WINDOWS_SOURCES, software_groups={},
        software_coverage_labels=managed_inventory.SOFTWARE_COVERAGE_LABELS,
        audit_coverage_rows=snapshot_supplement.coverage_rows(saved["report"], saved["transport"]) if saved else [],
        **options,
    )


class SnapshotPage(HTMLParser):
    """Inspect text in the visible OVAL section, not scripts or other risk summaries."""

    def __init__(self, html):
        super().__init__()
        self.downloads = []
        self.reports = []
        self.navigation = []
        self.sections = 0
        self.recording = False
        self.parts = []
        self.feed(html)
        self.close()
        self.summary = " ".join(" ".join(self.parts).split())

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "section" and attr.get("aria-labelledby") == "snapshot-oval-heading":
            self.sections += 1
            self.recording = "hidden" not in attr and attr.get("aria-hidden") != "true"
        if tag == "a" and "/download?" in attr.get("href", ""):
            self.downloads.append(attr["href"])
        if tag == "a" and "?report=" in attr.get("href", ""):
            self.reports.append(attr["href"])
        if tag == "a" and attr.get("href", "").endswith("#saved-snapshots"):
            self.navigation.append(attr["href"])

    def handle_endtag(self, tag):
        if tag == "section":
            self.recording = False

    def handle_data(self, data):
        if self.recording:
            self.parts.append(data)


class SnapshotUiTests(TestCase):
    def test_history_preserves_the_filters_with_and_without_a_selected_snapshot(self):
        saved = snapshot()
        saved["origin_snapshot_id"] = "origin"
        other = {**saved, "id": "other"}
        current = urlencode({"q": "Узел A&B", "subnet": "192.0.2.0/24", "sort": "subnet_asc"})
        filters = current + "&history=1"
        root = "/projects/example/network/managed-inventory?"
        for selected, expected in ((None, ["s1"]), (saved, ["origin", "other", "s1"])):
            with self.subTest(selected=bool(selected)):
                page = SnapshotPage(card(selected, rows=[saved], reassessments=[other, saved],
                                         snapshot_history=True, snapshot_filters=filters,
                                         snapshot_view_filters=current, next_page="s1"))
                self.assertEqual(page.reports, [root + "report=" + key + "&" + filters for key in expected])
                self.assertIn(root + current + "#saved-snapshots", page.navigation)
                self.assertIn(root + "before=s1&" + filters + "#saved-snapshots", page.navigation)
                self.assertEqual(page.sections, int(bool(selected)))
                self.assertEqual(len(page.downloads), 2 if selected else 0)

    def test_native_links_offer_the_supported_formats_and_keep_encryption(self):
        base = "/projects/example/network/managed-inventory/s1/download?format="
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                page = card(snapshot(), encrypted=encrypted)
                self.assertEqual(SnapshotPage(page).downloads, [base + "json", base + "html"])
                for label in ("JSON", "HTML"):
                    self.assertIn("Скачать " + label + (".age" if encrypted else "") + "</a>", page)
        self.assertEqual(SnapshotPage(card(snapshot(), native=False)).downloads,
                         [base + name for name in ("json", "pdf", "html", "pdf&encrypted=1")])

    def test_card_and_html_keep_the_same_visible_counts_without_raw_values(self):
        saved = snapshot()
        summaries = []
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                html = render(saved)
                self.assertNotIn("PRIVATE_REGISTRY_OBSERVATION", html)
                self.assertNotIn("PrivateValue", html)
                self.assertIn("Запущенные процессы", html)
                self.assertIn("Собрано частично", html)
                page = SnapshotPage(html)
                self.assertEqual(page.sections, 1)
                summaries.append(page.summary)
                for phrase in (
                    "Собраны 2026-01-01T00:00:00Z", "Время расчёта · 2026-01-03T00:00:00Z",
                    "64 бита · найдено 1, подтверждено отсутствие 0",
                    "32 бита · найдено 0, подтверждено отсутствие 1",
                    "Уязвимость» · условие выполнено 1", "неизвестно 1", "не вычислено 1",
                    "Другие классы OVAL · 2", "исправления и конфигурация · 1",
                    "Доступно 9, неполных 4, нет в снимке 2", "Подтверждено отсутствие 6",
                    "Ошибки сбора 2", "частичные данные 1", "на отсутствующий объект · 2",
                    "Реестр · 4", "Файлы · 2", "с новым номером · 1", "a" * 64,
                ):
                    self.assertIn(phrase, page.summary)
        self.assertEqual(len(summaries), 2)
        self.assertEqual(summaries[0], summaries[1])

    def test_legacy_snapshot_cannot_suggest_that_missing_observations_prove_absence(self):
        saved = snapshot()
        report = saved["report"]
        for key in ("registry_facts", "registry_facts_at", "registry_facts_inherited"):
            report.pop(key)
        evaluation = report["windows_oval"]["evaluation"]
        evaluation.pop("registry_views")
        evaluation["parts"][0]["coverage"].pop("diagnostics")
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                page = SnapshotPage(render(saved))
                self.assertIn("нет отдельных наблюдений реестра", page.summary)
                self.assertIn("нет в снимке 2", page.summary)
                self.assertNotIn("Подтверждено отсутствие", page.summary)
                self.assertNotIn("Ошибки сбора", page.summary)
                self.assertNotIn("бита ·", page.summary)

    def test_partial_msi_explains_the_failed_operation_and_limited_fallback(self):
        saved = snapshot()
        report = saved["report"]
        report.pop("windows_oval")
        report.pop("registry_facts")
        report["warnings"] = ["windows_software_incomplete"]
        report["software_coverage"] = {"msi": {
            "status": "partial", "records": 3, "errors": 1, "stage": "ProductsEx",
            "failed_operation": "ProductsEx", "hresult": -2147467259,
            "fallback": "Installer.Products", "scope": "machine/current-user",
        }}
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                html = render(saved)
                for text in ("Windows Installer", "Собрано частично", "записей 3", "ошибок 1",
                             "Операция с ошибкой · ProductsEx", "HRESULT · -2147467259",
                             "Installer.Products", "компьютер и текущий пользователь"):
                    self.assertIn(text, html)

    def test_msi_legacy_and_malformed_fields_never_leak_untrusted_messages(self):
        saved = snapshot()
        unknown = "PRIVATE_MSI_ERROR"
        row = {"status": "unavailable", "records": 0, "errors": 1}
        saved["report"]["software_coverage"] = {"msi": row}
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                old = render(saved)
                self.assertIn("Windows Installer", old)
                self.assertIn("Недоступно", old)
                self.assertNotIn("Операция с ошибкой", old)
                self.assertNotIn("HRESULT", old)
                row.update(stage=unknown, failed_operation=unknown, hresult=unknown,
                           fallback=unknown, scope=unknown, message=unknown)
                invalid = render(saved)
                self.assertNotIn(unknown, invalid)
                self.assertNotIn("Installer.Products", invalid)
                self.assertNotIn("HRESULT", invalid)
                row.update(failed_operation="CreateObject", hresult=2147942405)
                denied = render(saved)
                self.assertIn("Операция с ошибкой · CreateObject", denied)
                self.assertIn("HRESULT · 2147942405", denied)
                row.update(status="complete")
                self.assertNotIn("HRESULT", render(saved))
                row.clear()
                row.update(status="unavailable", records=0, errors=1)

    def test_unavailable_evaluation_has_no_synthetic_zero_results(self):
        saved = snapshot()
        report = saved["report"]
        report.pop("windows_oval")
        report["warnings"] = ["windows_oval_unavailable", "updates_unavailable"]
        self.assertIn("Список обновлений недоступен.", card(saved))
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                html = render(saved)
                self.assertEqual(html.count("Не удалось выполнить расчёт Windows OVAL"), 1)
                self.assertNotIn("условие выполнено 0", html)
                self.assertNotIn("PRIVATE_REGISTRY_OBSERVATION", html)
        report.pop("registry_facts")
        report["warnings"] = []
        for render in (card, managed_audit_report.render_html):
            self.assertEqual(SnapshotPage(render(saved)).sections, 0)
