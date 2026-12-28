"""Only render pre-existing fictitious report rows. No catalog, database or collection is used."""
from copy import deepcopy
from unittest import TestCase

from auditledger import managed_audit_report
from test_snapshot_ui import card, snapshot


def windows_snapshot(*, include_cve=False, status="evaluated"):
    saved = snapshot()
    finding = {
        "product": "Пример", "version": "1.2", "vendor": "Учебный издатель",
        "scope": "application", "severity": "high", "range": {"exact": True, "from": "1.2"},
        "remediation": "Уточните версию.", "score": 7.5,
    }
    saved["report"]["audit"].update(
        catalog_status=status,
        vulnerability_matches=[dict(finding, id="CVE-2099-9001", bdu_ids=[])] if include_cve else [],
        bdu_only=[dict(finding, id="BDU:2099-90002", bdu_ids=["BDU:2099-90002"],
                       referenced_cves=["CVE-2099-9003"])],
    )
    return saved


def linux_snapshot(**fields):
    saved = snapshot()
    saved["platform"] = "linux"
    saved["report"] = {
        "platform": "linux", "host": "fixture", "os": "Linux", "software": [],
        "linux_cpe": {"source": "nvd-cve", "cpe": "cpe:2.3:o:example:fixture:1:*:*:*:*:*:*:*",
                      "status": "evaluated", "findings": [], **fields},
    }
    return saved


class SavedCatalogDisplayTests(TestCase):
    def test_bdu_only_and_mixed_groups_count_cards_not_cves(self):
        for include_cve, count in ((False, 1), (True, 2)):
            with self.subTest(include_cve=include_cve):
                saved = windows_snapshot(include_cve=include_cve)
                original = deepcopy(saved)
                html = managed_audit_report.render_html(saved)
                self.assertIn(f"Пример 1.2 · Карточки ({count})</summary>", html)
                self.assertIn(f"Карточки уязвимостей по версиям ПО и ОС · {count}", html)
                self.assertIn('href="https://bdu.fstec.ru/vul/2099-90002"', html)
                self.assertIn("Ссылки из карточки БДУ без присвоения · CVE-2099-9003", html)
                self.assertNotIn("CVERecord?id=CVE-2099-9003", html)
                self.assertEqual("CVERecord?id=CVE-2099-9001" in html, include_cve)
                self.assertEqual(saved, original)

    def test_snapshot_keeps_bdu_visible_without_assigned_cves(self):
        for status in ("evaluated", "unavailable"):
            with self.subTest(status=status):
                html = card(windows_snapshot(status=status))
                self.assertIn("Карточки уязвимостей по версиям ПО и ОС · 1", html)
                self.assertIn("БДУ без присвоенной CVE · 1", html)
                self.assertIn("HTML и PDF", html)
                self.assertEqual("Совпадений CVE по версиям · 0" in html, status == "evaluated")
                self.assertEqual("редакция CVE недоступна" in html, status == "unavailable")
                export = managed_audit_report.render_html(windows_snapshot(status=status))
                self.assertEqual("редакция CVE недоступна" in export, status == "unavailable")
                self.assertIn("Карточки уязвимостей по версиям ПО и ОС · 1", export)
                self.assertIn("BDU:2099-90002", export)
                self.assertNotIn("Совпадений по проверенным версиям нет.", export)

    def test_snapshot_missing_catalog_is_not_zero_matches(self):
        saved = snapshot()
        saved["report"]["audit"]["catalog_status"] = "unavailable"
        html = card(saved)
        self.assertNotIn("Карточки уязвимостей по версиям ПО и ОС · 0", html)
        self.assertNotIn("Совпадений CVE по версиям · 0", html)

    def test_empty_results_require_a_saved_catalog_evaluation(self):
        for status, notice in (
            ("unavailable", "Для этого снимка редакция CVE недоступна."),
            (None, "Оценка по каталогу CVE не подтверждена."),
            ("evaluated", ""),
        ):
            with self.subTest(status=status):
                saved = snapshot()
                if status:
                    saved["report"]["audit"]["catalog_status"] = status
                original = deepcopy(saved)
                html = managed_audit_report.render_html(saved)
                blocks = managed_audit_report.pdf_story(saved, include_toc=False)
                pdf = "\n".join(p.getPlainText() for p in blocks if hasattr(p, "getPlainText"))
                evaluated = status == "evaluated"
                self.assertEqual("Совпадений по проверенным версиям нет." in html, evaluated)
                self.assertEqual("Карточки уязвимостей по версиям ПО и ОС · 0" in html, evaluated)
                self.assertEqual('class="chart"' in html, evaluated)
                self.assertEqual("В этом снимке нет совпадений CVE по версиям приложений." in pdf, evaluated)
                if notice:
                    for view in (card(saved), html, pdf):
                        self.assertIn(notice, view)
                self.assertIn('id="overview"', html)
                self.assertIn('id="vulnerabilities"', html)
                self.assertEqual(saved, original)

    def test_linux_cpe_names_saved_source_and_preserves_its_link(self):
        saved = linux_snapshot(revision="fixture-r1", findings=[
            {"id": "CVE-2099-9004", "status": "probable", "reason": "Учебная запись."},
        ])
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                html = render(saved)
                self.assertIn("NVD CVE · fixture-r1", html)
                self.assertIn('href="https://nvd.nist.gov/vuln/detail/CVE-2099-9004"', html)
                self.assertIn("Вероятно", html)
        blocks = managed_audit_report.pdf_story(saved, include_toc=False)
        text = "\n".join(block.getPlainText() for block in blocks if hasattr(block, "getPlainText"))
        self.assertIn("NVD CVE · fixture-r1", text)
        self.assertIn("CVE-2099-9004", text)
        self.assertIn("Вероятно", text)

    def test_snapshot_and_html_contents_link_only_to_saved_catalog_sections(self):
        windows = windows_snapshot()
        linux = linux_snapshot(revision="fixture-r1")
        for page, target, label in (
            (card(windows), "snapshot-security", "БДУ и CVE"),
            (card(linux), "snapshot-linux-cpe", "Linux по CPE · NVD"),
            (managed_audit_report.render_html(linux), "linux-cpe", "Linux по CPE · NVD"),
        ):
            with self.subTest(target=target):
                self.assertIn(f'href="#{target}">{label}</a>', page)
                self.assertEqual(page.count(f'id="{target}"'), 1)
        self.assertNotIn('href="#snapshot-linux-cpe"', card(windows))
        self.assertNotIn('href="#linux-cpe"', managed_audit_report.render_html(windows))
        self.assertNotIn('href="#snapshot-security"', card(linux))
        self.assertNotIn('href="#snapshot-security"', card(snapshot()))

    def test_linux_cpe_distinguishes_empty_and_unavailable_results(self):
        for render in (card, managed_audit_report.render_html):
            with self.subTest(renderer=render.__name__):
                empty = render(linux_snapshot(revision="fixture-r1"))
                unknown = render(linux_snapshot(status="unavailable"))
                label = "В проверенной редакции точных совпадений CPE нет."
                self.assertIn(label, empty)
                self.assertNotIn(label, unknown)
                self.assertIn("Каталог NVD недоступен", unknown)
