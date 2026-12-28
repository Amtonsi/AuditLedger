"""Render real Windows inventory pages using synthetic, local-only observations."""
import json
from datetime import datetime, timezone
from html.parser import HTMLParser
from unittest import TestCase
from urllib.parse import urlencode

from jinja2 import Environment, PackageLoader, select_autoescape

from auditledger import managed_audit_report, managed_inventory, snapshot_supplement, windows_audit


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


def card(saved, *, encrypted=False, rows=(), **options):
    env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape(("html",)))
    return env.get_template("managed_inventory.html").render(
        project={"id": "example"}, request={"url": {"path": "/projects/example/network/managed-inventory"}},
        user=False, url_for=lambda name, path: "/static" + path, selected=saved, rows=rows, snapshot_sort="recent",
        report_encryption_required=lambda: encrypted, report_encryption_available=lambda: True,
        can_reassess=False, can_manage_agents=False,
        software_sources=managed_inventory.WINDOWS_SOURCES, software_groups=managed_inventory.WINDOWS_SOFTWARE_GROUPS,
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
    def test_completed_task_offers_a_valid_optional_encryption_link(self):
        env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape(("html",)))
        template = env.get_template("tasks.html")
        for available, required in ((True, False), (True, True), (False, False)):
            with self.subTest(available=available, required=required):
                page = template.render(
                    request={"url": {"path": "/projects/p/tasks"}}, user=False, project={"id": "p", "name": "Test"},
                    can_manage=False, tasks=[], runs=[], draft={}, inventory_groups={}, inventory_options={}, modes={},
                    url_for=lambda name, path: "/static" + path, report_encryption_available=lambda: available,
                    report_encryption_required=lambda: required, operation_labels={"completed": "OK"},
                    selected={"id": "op", "task_id": "task", "status": "completed", "payload": {},
                              "result": {"known": 1, "received": 1, "counts": {}}},
                )
                link = '/projects/p/tasks/reports/op?format=pdf&amp;encrypted=true'
                self.assertEqual(page.count(link), int(available and not required))
                self.assertNotIn("encrypted=1", page)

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
                download = "/projects/example/network/managed-inventory/s1/download?format="
                formats = ("json", "pdf", "html", "pdf&encrypted=true") if selected else ()
                self.assertEqual(page.downloads, [download + name for name in formats])

    def test_project_mark_keeps_its_layers_without_the_full_portal_bitmap(self):
        html = card(snapshot())
        self.assertIn('class="workspace-sky"', html)
        self.assertIn('class="instrument-deck"', html)
        self.assertIn('class="portal-canvas"', html)
        self.assertNotIn('supernova.png', html)

    def test_native_links_offer_the_supported_formats_and_keep_encryption(self):
        base = "/projects/example/network/managed-inventory/s1/download?format="
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                page = card(snapshot(), encrypted=encrypted)
                formats = ["json", "pdf", "html"]
                expected = [base + name for name in formats]
                if not encrypted:
                    expected.append(base + "pdf&encrypted=true")
                self.assertEqual(SnapshotPage(page).downloads, expected)
                for name in formats:
                    self.assertIn("Скачать " + name.upper() + (".age" if encrypted else "") + "</a>", page)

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

    def test_positive_oval_count_is_separate_from_zero_version_matches(self):
        saved = snapshot()
        saved["report"]["audit"].update(vulnerability_matches=[], bdu_only=[])
        unconfirmed = managed_audit_report.render_html(saved)
        self.assertIn("Уязвимость» · условие выполнено 1", SnapshotPage(unconfirmed).summary)
        self.assertIn("Оценка по каталогу CVE не подтверждена.", unconfirmed)
        self.assertNotIn("Карточки уязвимостей по версиям ПО и ОС · 0", unconfirmed)
        saved["report"]["audit"]["catalog_status"] = "evaluated"
        html = managed_audit_report.render_html(saved)
        self.assertIn("Уязвимость» · условие выполнено 1", SnapshotPage(html).summary)
        self.assertIn("Карточки уязвимостей по версиям ПО и ОС · 0", html)
        self.assertIn("Результаты Windows OVAL показаны отдельно", html)
        self.assertNotIn("Карточки уязвимостей · 0", html)

    def test_outcome_bar_is_status_proportional_and_excludes_other_classes(self):
        saved = snapshot()
        assessment = saved["report"]["windows_oval"]
        assessment["counts"] = {"true": 2, "false": 19, "unknown": 6, "error": 1,
                                "not evaluated": 2, "not applicable": 4,
                                "non_vulnerability": 100, "unclassified": 15}
        html = card(saved)
        self.assertIn('class="oval-distribution" aria-hidden="true" viewBox="0 0 34 1"', html)
        for name, position, width in (("matched", 0, 2), ("clear", 2, 19), ("unknown", 21, 6),
                                      ("errors", 27, 1), ("skipped", 28, 2), ("outside", 30, 4)):
            with self.subTest(status=name):
                self.assertIn(f'<rect class="oval-{name}" x="{position}" y="0" width="{width}"', html)
        export = managed_audit_report.render_html(saved)
        self.assertEqual(SnapshotPage(html).summary, SnapshotPage(export).summary)
        self.assertNotIn('class="oval-distribution"', export)
        assessment["counts"] = {"non_vulnerability": 8}
        self.assertNotIn('class="oval-distribution"', card(saved))
        saved["report"].pop("windows_oval")
        self.assertNotIn('class="oval-distribution"', card(saved))

    def test_snapshot_section_links_have_real_targets_and_selected_row(self):
        saved = snapshot()
        report = saved["report"]
        report["software"] = [{"kind": "application", "name": "Demo"}]
        report["software_coverage"] = {"registry": {"status": "complete", "records": 1}}
        html = card(saved, rows=[saved])
        for name in ("snapshot-oval-heading", "snapshot-coverage", "snapshot-sources", "snapshot-programs"):
            with self.subTest(target=name):
                self.assertIn(f'href="#{name}"', html)
                self.assertEqual(html.count(f'id="{name}"'), 1)
        self.assertIn('aria-current="page" href="/projects/example/network/managed-inventory?report=s1"', html)
        for key in ("software_coverage", "audit", "windows_oval", "registry_facts"):
            report.pop(key)
        report.update(software=[], warnings=[])
        html = card(saved, rows=[saved])
        self.assertNotIn('aria-label="Содержимое снимка"', html)
        self.assertNotIn('href="#snapshot-oval-heading"', html)
        self.assertIn('href="#saved-snapshots"', html)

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

    def test_extended_msi_warning_survives_import_and_restricts_only_msi(self):
        source = {"platform": "windows", "os": "Windows 11", "software": [], "updates": [],
                  "warnings": ["msi_ex_unavailable", "PRIVATE_MSI_TEXT", "msi_ex_unavailable"],
                  "software_coverage": {"registry": {"status": "complete", "records": 0}}}
        for before, after in (("complete", "partial"), ("partial", "partial"), ("unavailable", "unavailable")):
            with self.subTest(before=before):
                source["software_coverage"]["msi"] = {"status": before, "records": 0}
                report = managed_inventory.windows_report(json.dumps(source).encode())
                self.assertEqual(report["warnings"].count("msi_ex_unavailable"), 1)
                self.assertIn("windows_software_incomplete", report["warnings"])
                self.assertNotIn("PRIVATE_MSI_TEXT", report["warnings"])
                self.assertEqual(report["software_coverage"]["msi"]["status"], after)
                self.assertEqual(report["software_coverage"]["registry"]["status"], "complete")

    def test_msi_warning_is_readable_in_the_snapshot_card(self):
        saved = snapshot()
        saved["report"]["warnings"] = ["msi_ex_unavailable", "windows_software_incomplete"]
        page = card(saved)
        self.assertIn("Не удалось получить список MSI для всех пользователей.", page)
        self.assertNotIn("msi_ex_unavailable", page)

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

    def test_damaged_inventory_rows_do_not_suggest_a_collection_limit(self):
        saved = snapshot()
        report = saved["report"]
        report.pop("collection")
        report["warnings"] = ["software_rows_invalid", "updates_rows_invalid"]
        html = card(saved)
        for field in ("ПО", "обновлений"):
            self.assertEqual(html.count(f"Часть записей {field} не удалось прочитать. Остальные сохранены."), 1)
        self.assertNotIn("больше лимита", html)
        self.assertNotIn("_rows_invalid", html)
        report["warnings"] = ["software_truncated", "updates_truncated"]
        self.assertEqual(card(saved).count("больше лимита"), 2)

    def test_partial_policy_preserves_explicit_zero_and_hides_missing_values(self):
        saved = snapshot()
        report = saved["report"]
        report["collection"]["transport"] = "rpc"
        policy = {"status": "partial", "value": {"values": {
            "LockoutBadCount": 0, "MinimumPasswordLength": 12, "PasswordHistorySize": None,
        }}}
        report["audit"]["sections"]["password_policy"] = policy
        report["collection"]["sections"]["password_policy"] = "partial"
        html = card(saved, password_fields=windows_audit.PASSWORD_FIELDS)
        for fact in ("Парольная политика и блокировка · Собрано частично",
                     "Порог блокировки, попыток</dt><dd>0</dd>",
                     "Минимальная длина, символов</dt><dd>12</dd>",
                     "История паролей, записей</dt><dd>—</dd>"):
            self.assertIn(fact, html)
        policy["value"]["values"]["UnknownProperty"] = "UNLISTED_POLICY"
        exported = managed_audit_report.render_html(saved)
        self.assertNotIn("UNLISTED_POLICY", exported)
        self.assertIn("LockoutBadCount</td><td>0</td>", exported)
        self.assertIn("PasswordHistorySize</td><td>—</td>", exported)
        for status, value in (("partial", {}), ("partial", {"values": {}}),
                              ("partial", {"values": {"PasswordHistorySize": None}}),
                              ("partial", {"values": {"ExampleOnly": 1}}),
                              ("unavailable", {"values": {"MinimumPasswordLength": 8}})):
            policy.update(status=status, value=value)
            report["collection"]["sections"]["password_policy"] = status
            self.assertNotIn("Парольная политика и блокировка", card(saved, password_fields=windows_audit.PASSWORD_FIELDS))
            self.assertNotIn("MinimumPasswordLength</td>", managed_audit_report.render_html(saved))
        policy.update(status="collected", value={"values": {"MinimumPasswordLength": 12}})
        report["collection"]["sections"]["password_policy"] = "collected"
        self.assertIn("Парольная политика и блокировка</summary>", card(saved, password_fields=windows_audit.PASSWORD_FIELDS))

    def test_system_file_card_does_not_invent_wmi_source_for_signed_sample(self):
        saved = snapshot()
        files = {"scope": "system_sample", "files": [
            {"path": "file-a", "status": "collected", "version": "1", "signature": "Verified<Example>"},
            {"path": "file-b", "status": "absent"}, {"path": "file-c", "status": "no_version"},
            {"path": "file-d", "status": "unreported"}]}
        saved["report"]["audit"]["sections"]["system_files"] = {"status": "partial", "value": files}
        for source in ("", "WMI:CIM_DataFile"):
            with self.subTest(source=source):
                files["source"] = source
                html = card(saved, file_collection_states=windows_audit.FILE_COLLECTION_STATES)
                self.assertEqual("Источник WMI" in html, bool(source))
                exported = managed_audit_report.render_html(saved)
                self.assertIn("Verified&lt;Example&gt;", exported)
                for text in ("Файл не найден", "Файл без версии", "Нет результата запроса"):
                    self.assertIn(text, html)
                    self.assertIn(text, exported)
                self.assertNotIn(" · unreported", exported)
        saved["report"]["audit"]["sections"]["system_files"]["status"] = "unavailable"
        self.assertNotIn("file-a", card(saved, file_collection_states=windows_audit.FILE_COLLECTION_STATES))
        self.assertNotIn("file-a", managed_audit_report.render_html(saved))

    def test_agentless_coverage_keeps_unlisted_sections_and_partial_counts(self):
        saved = snapshot()
        report = saved["report"]
        report["collection"]["transport"] = "winrm"
        sections = report["audit"]["sections"]
        sections.update({
            "hardware": {"status": "partial", "value": {"processors": [{}], "interfaces": []}},
            "services": {"status": "partial", "reason": "timeout",
                         "value": {"entries": [{"name": "example"}], "scope": "registry_sample"}},
            "processes": {"status": "partial", "value": {"total": 4, "entries": [
                {"pid": 17, "name": "process", "path_status": "collected"},
                {"pid": 4, "name": "system", "path_status": "not_applicable"},
                {"pid": 12, "name": "example", "path_status": "unavailable"}]}},
        })
        before = str(report)
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                html = render(saved)
                for text in ("WinRM HTTPS · Собрано частично", "Процессоры · 1", "Интерфейсы · 0",
                             "Истекло время чтения", "Список из реестра", "Службы · 1",
                             "Процессы · 3 из 4", "Путь доступен · 1", "Путь недоступен · 1", "Путь неприменим · 1"):
                    self.assertIn(text, html)
                self.assertNotIn("Диски · 0", html)
        self.assertEqual(str(report), before)

    def test_secondary_registry_keeps_own_status_without_promoting_overall_result(self):
        saved = snapshot()
        report = saved["report"]
        report["collection"] = {"transport": "winrm", "sections": {"software.registry": "partial"}}
        report["wmi_registry"] = {"used": True, "original": "partial", "status": "complete"}
        for expected in ("WMI/RPC · Собрано", "WMI/RPC · Собрано частично"):
            rows = snapshot_supplement.coverage_rows(report, "offline")
            row = next(row for row in rows if len(row["observations"]) == 2)
            self.assertEqual(row["status"], "Собрано частично")
            self.assertEqual(row["observations"], ["WinRM HTTPS · Собрано частично", expected])
            report["wmi_registry"].pop("status", None)

    def test_file_versions_are_separate_from_the_display_version_and_escaped(self):
        saved = snapshot()
        saved["report"]["software_coverage"] = {"files": {"status": "complete", "records": 2}}
        saved["report"]["software"] = [
            dict(kind="file", name="Archive", version="4.5", evidence=[
                dict(source="files", reference="archive.exe", file_version="4, 5 <build> & rc", product_version="4.5 <Pro>"),
                dict(source="files", reference="other.exe"),
            ]),
            dict(kind="application", name="Viewer", version="2.0", evidence=[
                dict(source="registry", reference="Viewer", file_version="PRIVATE_FILE", product_version="PRIVATE_PRODUCT"),
            ]),
        ]
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                html = render(saved)
                self.assertIn("<td>Archive</td><td>4.5</td>", html)
                self.assertIn("Версия файла (исходный текст) · <code>4, 5 &lt;build&gt; &amp; rc</code>", html)
                self.assertIn("Версия продукта · <code>4.5 &lt;Pro&gt;</code>", html)
                self.assertEqual(html.count("Версия файла (исходный текст)"), 1)
                self.assertEqual(html.count("Версия продукта ·"), 1)
                self.assertNotIn("PRIVATE_FILE", html)
                self.assertNotIn("PRIVATE_PRODUCT", html)

    def test_current_user_software_sources_are_labelled_and_not_promoted(self):
        raw = {"msi": {"status": "partial", "records": 2, "errors": 1, "native_status": 5,
                       "failed_operation": "MsiEnumProductsExW", "fallback": "MsiEnumProductsExW",
                       "scope": "machine/current-user"},
               "appx": {"status": "partial", "records": 7, "errors": 1, "scope": "current-user"}}
        saved = snapshot()
        report = saved["report"]
        report.pop("collection")
        report["software_coverage"] = managed_inventory.windows_coverage(raw)
        for key in raw:
            self.assertEqual(report["software_coverage"][key], raw[key])
        for render in (card, managed_audit_report.render_html):
            html = render(saved)
            for text in ("MsiEnumProductsExW", "Код Windows · 5", "компьютер и текущий пользователь",
                         "Только текущий пользователь"):
                self.assertIn(text, html)

    def test_com_msi_user_scope_cannot_claim_complete_coverage(self):
        row = {"status": "complete", "records": 2, "scope": "machine/current-user",
               "fallback": "Installer.ProductsEx", "failed_operation": "ProductsEx", "hresult": -2147467259}
        saved = snapshot()
        report = saved["report"]
        report.pop("collection")
        report["software_coverage"] = managed_inventory.windows_coverage({"msi": row})
        self.assertEqual(report["software_coverage"]["msi"], {**row, "status": "partial"})
        for render in (card, managed_audit_report.render_html):
            html = render(saved)
            for text in ("Операция с ошибкой · ProductsEx", "HRESULT · -2147467259",
                         "компьютер и текущий пользователь"):
                self.assertIn(text, html)

    def test_native_reason_and_code_are_shown_only_for_allowed_unavailable_observations(self):
        saved = snapshot()
        section = {"status": "unavailable", "reason": "secure_boot_variable", "code": 5}
        saved["report"]["audit"]["sections"]["secure_boot"] = section
        for render in (card, managed_audit_report.render_html):
            html = render(saved)
            self.assertIn("Не удалось прочитать переменную Secure Boot", html)
            self.assertIn("Код Windows · 5", html)
        for change in ({"code": True}, {"code": -2147483649}, {"code": 4294967296},
                       {"code": "PRIVATE_NATIVE_ERROR"}, {"reason": "PRIVATE_NATIVE_ERROR"}, {"status": "collected"}):
            with self.subTest(case=change):
                saved["report"]["audit"]["sections"]["secure_boot"] = {**section, **change}
                html = card(saved)
                self.assertNotIn("PRIVATE_NATIVE_ERROR", html)
                self.assertNotIn("Код Windows ·", html)
