"""Render saved, synthetic report rows without starting a server."""

from datetime import datetime, timezone
from html.parser import HTMLParser
from unittest import TestCase

from jinja2 import Environment, PackageLoader, select_autoescape

from auditledger import oval, oval_export


def inventory(instance, **extra):
    return {"id": "oval:fixture:def:1", "class": "inventory", "version": "3",
            "instance": instance, "result": "true", "title": "Пример",
            "references": [], "tests": [], **extra}


def render(rows, policies=()):
    env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape())
    env.globals.update(url_for=lambda route, path: "/static" + path,
                       report_encryption_required=lambda: False, report_encryption_available=lambda: False)
    saved = {"id": "report", "asset": "192.0.2.20", "platform": "windows", "source_name": "Пример",
             "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc), "input_sha256": "a" * 64,
             "report": {"total": len(rows) + len(policies), "counts": {"non_vulnerability": len(rows)},
                        "results": rows, "policy_results": policies}}
    card = env.get_template("node_reports.html").render(
        request={"url": {"path": "/projects/fixture/network/node-reports"}},
        project={"id": "fixture", "name": "Пример", "training": False}, project_id="fixture",
        selected=saved, rows=rows, pages=1, result_labels=oval.RESULT_LABELS,
    )
    export = env.get_template("node_report_export.html").render(**oval_export.report_context(saved))
    return {"card": card, "export": export}


def visible(html):
    parts = []
    parser = HTMLParser()
    parser.handle_data = parts.append
    parser.feed(html)
    parser.close()
    return " ".join(" ".join(parts).split())


class ReportInstanceTests(TestCase):
    def test_renumbering_preserves_version_profile_and_both_instances(self):
        for current in ("2", "4", "1"):
            row = inventory(current, source_profile="alpha", source_instance="7")
            for kind, html in render([row]).items():
                with self.subTest(kind=kind, current=current):
                    text = visible(html)
                    self.assertIn("Профиль alpha · исходный экземпляр 7", text)
                    if kind == "card":
                        self.assertIn(f"Версия 3 · текущий экземпляр {current}", text)
                    else:
                        self.assertIn("Версия Текущий экземпляр", text)
                        self.assertIn(f"3 {current} inventory true", text)

    def test_source_fields_are_independent_and_escaped(self):
        profile = 'alpha</small><b>extra</b>&"'
        for kind, html in render([inventory("2", source_profile=profile),
                                  inventory("4", source_instance="7<&>")]).items():
            with self.subTest(kind=kind):
                self.assertNotIn("<b>extra</b>", html)
                self.assertNotIn("7<&>", html)
                text = visible(html)
                self.assertIn("Профиль " + profile, text)
                self.assertIn("исходный экземпляр 7<&>", text.lower())
                self.assertEqual(text.lower().count("исходный экземпляр"), 1)

    def test_older_rows_do_not_invent_provenance(self):
        for kind, html in render([inventory("4")]).items():
            with self.subTest(kind=kind):
                text = visible(html)
                self.assertNotIn("исходный экземпляр", text.lower())
                self.assertNotIn("Профиль ", text)
                self.assertIn("Версия 3 · экземпляр 4" if kind == "card" else "3 4 inventory true", text)

    def test_missing_current_instance_is_not_replaced_by_the_original(self):
        row = inventory(None, source_profile="alpha", source_instance="7")
        for kind, html in render([row]).items():
            with self.subTest(kind=kind):
                text = visible(html)
                self.assertIn("Профиль alpha · исходный экземпляр 7", text)
                self.assertNotIn("текущий экземпляр 7", text.lower())
                self.assertNotIn("None", text)
                if kind == "export":
                    self.assertIn("3 — inventory true", text)

    def test_repeated_ids_keep_their_own_profile_and_numbers(self):
        rows = [inventory("2", source_profile="alpha", source_instance="7"),
                inventory("4", source_profile="beta", source_instance="9")]
        for kind, html in render(rows).items():
            with self.subTest(kind=kind):
                records = [visible(tr.split("</tr>", 1)[0]) for tr in html.split("<tr>")
                           if "oval:fixture:def:1" in tr]
                self.assertEqual(len(records), 2)
                for record, row in zip(records, rows):
                    self.assertIn(f"Профиль {row['source_profile']} · исходный экземпляр {row['source_instance']}", record)
                    self.assertIn(f"текущий экземпляр {row['instance']}" if kind == "card"
                                  else f"3 {row['instance']} inventory true", record)

    def test_policy_rows_show_their_own_metadata(self):
        policy = inventory("4", source_profile="alpha", source_instance="7",
                           class_label="Конфигурация", label="Пример условия")
        policy["class"] = "compliance"
        for kind, html in render([], [policy]).items():
            with self.subTest(kind=kind):
                text = visible(html)
                self.assertIn("Профиль alpha · исходный экземпляр 7", text)
                self.assertIn("Версия 3 · текущий экземпляр 4", text)
