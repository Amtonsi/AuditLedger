"""Comparison pages and exports must identify the original OVAL instance."""
from datetime import datetime, timedelta, timezone
from html import escape
import unittest
from unittest.mock import patch

from jinja2 import Environment, PackageLoader, select_autoescape
from reportlab.platypus import LongTable, Paragraph

from auditledger import oval, oval_compare, task_compare, task_comparison_export


def comparison_row(profile, instance):
    def report(display, result):
        return {"results": [{"id": "oval:fixture:def:1", "version": "2", "instance": display,
                             "title": "Пример", "references": ["CVE-2099-0017"], "result": result,
                             "source_profile": profile, "source_instance": instance}],
                "evaluation": {"parts": [{"profile": profile, "rules_sha256": "a" * 64}]}}

    rows, _ = oval_compare.compare(report("41", "false"), report("73", "true"))
    return rows[0]


def pages(row, *, windows=None, unpaired=False, coverage=None):
    env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape())
    env.globals.update(url_for=lambda route, path: "/static" + path,
                       report_encryption_required=lambda: False, report_encryption_available=lambda: False)
    project = {"id": "fixture", "name": "Пример", "training": False}
    run = {"name": "Проверка", "created_at": datetime(2026, 12, 1, tzinfo=timezone.utc),
           "asset": "192.0.2.15", "platform": "windows", "report": {}, "source_name": "Тест", "input_sha256": "a" * 64}
    old, new = dict(run, id="old"), dict(run, id="new")
    node = env.get_template("node_reports_compare.html").render(
        request={"url": {"path": "/projects/fixture/network/node-reports/compare"}}, project=project,
        project_id=project["id"], baseline=old, current=new, rows=[row], pages=1, counts={row["status"]: 1},
        statuses=oval_compare.LABELS, reasons=oval_compare.REASONS, result_labels=oval.RESULT_LABELS)
    finding = dict(row, asset=run["asset"], before_version="2", after_version="2")
    delta = {"paired": 1, "skipped": 0, "managed": False, "known": [1, 1], "received": [1, 1],
             "same_scope": True, "complete": True, "findings": [finding], "nodes": [], "node_count": 0,
             "compared_hosts": 1, "finding_count": 1, "oval": {row["status"]: 1}}
    if windows is not None:
        delta.update(managed=True, windows_oval_comparison=windows)
    if unpaired:
        delta.update(paired=0, compared_hosts=0, skipped=1, findings=[], finding_count=0, oval={})
    if coverage is not None:
        delta.update(coverage)
    task = env.get_template("task_compare.html").render(
        request={"url": {"path": "/projects/fixture/tasks/compare"}}, project=project, runs=[old, new],
        baseline=old["id"], current=new["id"], delta=delta, oval_labels=oval_compare.LABELS)
    html = task_comparison_export.render(delta, old, new, "html")
    with patch.object(task_comparison_export, "Paragraph", wraps=Paragraph) as paragraph:
        pdf = task_comparison_export.render(delta, old, new, "pdf")
    return {"node": node, "task": task, "html": html,
            "pdf_text": "\n".join(call.args[0] for call in paragraph.call_args_list)}, pdf


class ComparisonDisplayTests(unittest.TestCase):
    def test_short_profile_rows_stay_on_one_page_with_one_header_per_page(self):
        # A row with a valid 63-character profile always fits on a fresh page.
        # An in-row split can otherwise repeat the header in the previous page's tail.
        seen = []

        class ObservedTable(LongTable):
            def drawOn(table, canvas, *args, **kwargs):
                if table._ncols == 5:
                    seen.append((canvas.getPageNumber(), table._nrows - 1))
                return super().drawOn(canvas, *args, **kwargs)

        sample = {"asset": "192.0.2.233", "before": 1, "after": 1, "matched": 1,
                  "changed": 0, "opposite": 0, "unresolved": 0, "unpaired_before": 0,
                  "unpaired_after": 0}
        rows = [dict(sample, profile=f"z{i:04d}x-" + ("m" if i % 3 else "i") * 54 + "-e")
                for i in range(153)]
        with patch.object(task_comparison_export, "LongTable", ObservedTable):
            _, pdf = pages(comparison_row("alpha", "1"), windows=rows)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(seen), 2)
        self.assertEqual(len(seen), len({page for page, _ in seen}))
        self.assertEqual(sum(count for _, count in seen), len(rows))

    def test_export_labels_source_order_and_received_times_without_mutating_reports(self):
        stamp = "2026-12-01T09:00:00Z"

        def source(key, **fields):
            return task_compare.provenance({"id": key, "platform": "windows",
                                            "report": {"facts_captured_at": stamp, **fields}})

        early = source("z-first", facts_time_source="received")
        late = source("a-last", facts_time_source="agent")
        unknown = source("shared", facts_time_source="unknown", facts_captured_at="private-value")
        self.assertEqual(unknown["captured_at"], "private-value")
        row = comparison_row("alpha", "1")
        row.update(before_provenance=early, after_provenance=late)
        outputs, _ = pages(row)
        for name in ("html", "pdf_text"):
            section = outputs[name].split("Происхождение данных")[-1]
            self.assertLess(section.index("Ранний запуск"), section.index("Поздний запуск"))
            self.assertLess(section.index("z-first"), section.index("a-last"))
            self.assertIn("Снимок принят", section)
            self.assertIn("Время сбора", section)
            self.assertEqual(section.count(stamp), 2)
        self.assertNotIn("source_side", early)
        row.update(before_provenance=unknown, after_provenance=unknown)
        outputs, _ = pages(row)
        for name in ("html", "pdf_text"):
            section = outputs[name].split("Происхождение данных")[-1]
            self.assertEqual(section.count("Оба запуска"), 1)
            self.assertIn("Время сбора не подтверждено", section)
            self.assertNotIn("private-value", outputs[name])

    def test_directions_and_unknown_origins_are_visible_without_netting(self):
        from auditledger.answer_quality import AnswerQuality
        stats = AnswerQuality()
        for a, b in [("true", "true"), ("true", "unknown"), ("true", "not evaluated"),
                     ("true", "false"), ("false", "true"), ("false", "unknown"), ("false", "unknown")]:
            stats.record(a, b)
        data = {"asset": "192.0.2.15", "profile": "alpha", "before": 7, "after": 7, "matched": 7,
                "changed": 6, "opposite": 2, "unresolved": 4, "unpaired_before": 0, "unpaired_after": 0}
        outputs, _ = pages(comparison_row("alpha", "1"), windows=[data],
                           coverage={"windows_oval_quality": stats.summary()})
        for name in ("task", "html", "pdf_text"):
            with self.subTest(view=name):
                text = outputs[name]
                self.assertIn("Переходов в unknown из true — 1, из false — 2", text)
                self.assertIn("В раннем запуске — 4, в позднем — 2", text)
                self.assertIn("Сохранили true — 1, перешли в true — 1", text)
                self.assertIn("Переходов из true — 3", text)
                self.assertIn("(false — 1, unknown — 1, not evaluated — 1)", text)

    def test_previous_summary_without_timing_or_direction_keys_still_exports(self):
        from auditledger.answer_quality import AnswerQuality
        stats = AnswerQuality()
        stats.record("false", "unknown")
        old = stats.summary()
        for k in ("timing", "true_answers", "unknown_after_true", "unknown_after_false"):
            del old[k]
        data = {"asset": "192.0.2.15", "profile": "alpha", "before": 1, "after": 1, "matched": 1,
                "changed": 1, "opposite": 0, "unresolved": 1, "unpaired_before": 0, "unpaired_after": 0}
        outputs, pdf = pages(comparison_row("alpha", "1"), windows=[data],
                             coverage={"windows_oval_quality": old})
        self.assertTrue(pdf.startswith(b"%PDF-"))
        for name in ("task", "html", "pdf_text"):
            self.assertNotIn("Переходов из true", outputs[name])
            self.assertNotIn("Когда собраны данные", outputs[name])
            self.assertNotIn("Переходов в unknown из true", outputs[name])

    def test_export_run_times_use_utc_across_midnight_and_preserve_input_offsets(self):
        old = {"id": "early", "name": "Старое задание",
               "created_at": datetime(2026, 12, 2, 0, 0, 1, 123456, tzinfo=timezone(timedelta(hours=8)))}
        new = {"id": "later", "name": "Новое задание",
               "created_at": datetime(2026, 12, 1, 13, 30, 2, tzinfo=timezone(timedelta(hours=-3, minutes=-30)))}
        delta = {"managed": True, "paired": 0, "findings": [], "oval": {}, "nodes": [],
                 "same_scope": True, "complete": True, "skipped": 0, "finding_count": 0}
        html = task_comparison_export.render(delta, old, new, "html")
        with patch.object(task_comparison_export, "Paragraph", wraps=Paragraph) as paragraph:
            pdf = task_comparison_export.render(delta, old, new, "pdf")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        values = [call.args[0] for call in paragraph.call_args_list]
        self.assertIn("2026-12-01T16:00:01Z", html)
        self.assertIn("2026-12-01T17:00:02Z", html)
        self.assertIn("2026-12-01T16:00:01+00:00 · early", values)
        self.assertIn("2026-12-01T17:00:02+00:00 · later", values)
        self.assertNotIn("123456", html)
        self.assertEqual(old["created_at"].utcoffset(), timedelta(hours=8))
        self.assertEqual(new["created_at"].utcoffset(), timedelta(hours=-3, minutes=-30))
        naive = dict(old, created_at=datetime(2026, 12, 2, 0, 0, 1))
        self.assertIsNone(task_comparison_export.context(delta, naive, new)["older"]["created_at"].tzinfo)

    def test_unreadable_metadata_keeps_the_warning_even_without_any_rows(self):
        outputs, pdf = pages(comparison_row("alpha", "1"), windows=[], coverage={
            "findings": [], "finding_count": 0, "windows_audit_incomplete": {"before": 2, "after": 1},
            "windows_oval_incomplete": [{"asset": "192.0.2.15", "side": "before", "invalid_rows": True,
                                         "invalid_section": True, "declared": None, "observed": 0}]})
        self.assertTrue(pdf.startswith(b"%PDF-"))
        for name in ("task", "html", "pdf_text"):
            with self.subTest(view=name):
                self.assertIn("Часть сведений о находках повреждена", outputs[name])
                self.assertIn("Ранний запуск — 2, поздний — 1", outputs[name])
                self.assertIn("Повреждён раздел Windows OVAL", outputs[name])
                self.assertNotIn("изменений находок не обнаружено", outputs[name])
                self.assertNotIn("Как изменились ответы", outputs[name])

    def test_summary_and_exclusions_survive_all_three_comparison_views(self):
        from auditledger.answer_quality import AnswerQuality
        counts = AnswerQuality()
        counts.record("false", "unknown")
        counts.record("unknown", "unknown")
        counts.exclude("profile", 1, 2)
        data = {"asset": "192.0.2.15", "profile": "alpha", "before": 3, "after": 4, "matched": 2,
                "changed": 1, "opposite": 0, "unresolved": 2, "unpaired_before": 1, "unpaired_after": 2}
        counts.record_timing(True, None, None, [data])
        outputs, pdf = pages(comparison_row("alpha", "1"), windows=[data],
                             coverage={"windows_oval_quality": counts.summary()})
        self.assertTrue(pdf.startswith(b"%PDF-"))
        for name in ("task", "html", "pdf_text"):
            with self.subTest(name=name):
                self.assertIn("Как изменились ответы", outputs[name])
                self.assertIn("Когда собраны данные", outputs[name])
                self.assertIn("Один и тот же исходный снимок", outputs[name])
                self.assertIn("не подтверждают независимый сбор", outputs[name])
                self.assertIn("not evaluated", outputs[name])
                self.assertIn("Почему строки остались без пары", outputs[name])
                self.assertIn("Не подтверждена общая редакция профиля", outputs[name])

    def test_zero_pairs_never_imply_agreement(self):
        from auditledger.answer_quality import AnswerQuality
        quality = AnswerQuality()
        quality.exclude("missing", 0, 1)
        data = {"asset": "192.0.2.15", "profile": "alpha", "before": 0, "after": 1, "matched": 0,
                "changed": 0, "opposite": 0, "unresolved": 0, "unpaired_before": 0, "unpaired_after": 1}
        outputs, _ = pages(comparison_row("alpha", "1"), windows=[data], unpaired=True,
                           coverage={"windows_oval_quality": quality.summary()})
        for name in ("task", "html", "pdf_text"):
            self.assertIn("Нет сопоставимых ответов Windows OVAL.", outputs[name])
            self.assertNotIn("Число пар по всем профилям", outputs[name])
            self.assertNotIn("Когда собраны данные", outputs[name])

    def test_coverage_needs_common_nodes_and_zero_counts_are_not_callable(self):
        row = comparison_row("alpha", "1")
        for same, known, common in ((True, [0, 0], 0), (False, [1, 1], 0), (True, [2, 2], 2)):
            with self.subTest(same=same, known=known, common=common):
                outputs, _ = pages(row, unpaired=True, coverage={
                    "same_scope": same, "known": known, "received": [0, 0], "coverage_shared": common,
                })
                self.assertEqual("статусы узлов совпадают" in outputs["task"], bool(common))
                self.assertEqual("Нет общих адресов" in outputs["task"], not common)
                self.assertNotIn("built-in method", outputs["node"])
                self.assertNotIn("status=clear", outputs["node"])
        outputs, _ = pages(dict(row, status="clear"))
        self.assertIn("status=clear", outputs["node"])

    def test_import_archive_and_agent_list_keep_inventory_selected(self):
        env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape())
        env.globals.update(url_for=lambda route, path: "/static" + path)
        project = {"id": "fixture", "name": "Проект", "training": False}
        for tail, label in (("snapshot-folder", "Архив импорта снимков"), ("endpoint-agents", "Агенты сбора")):
            with self.subTest(tail=tail):
                url = "/projects/fixture/network/" + tail
                html = env.get_template("workspace.html").render(project=project, request={"url": {"path": url}})
                self.assertIn('managed-inventory" aria-current="page"', html)
                self.assertIn(f"<small>{label}</small>", html)

    def test_run_labels_distinguish_identical_times_and_names(self):
        outputs, _ = pages(comparison_row("alpha", "1"))
        for run_id in ("old", "new"):
            self.assertEqual(outputs["task"].count(f">{run_id} · 01.12.2026"), 2)

    def test_workspace_keeps_both_selected_ids_and_report_links(self):
        pages_html, _ = pages(comparison_row("alpha", "1"))
        for page in ("task", "node"):
            self.assertIn('aria-label="Разделы проекта"', pages_html[page])
            self.assertIn('/projects/fixture/network/managed-inventory', pages_html[page])
        for key in ("old", "new"):
            self.assertEqual(pages_html["task"].count(f' selected>{key} · '), 1)
        for kind in ("html", "pdf"):
            self.assertIn(f'?baseline=old&amp;current=new&amp;format={kind}', pages_html["task"])
        self.assertIn('?report_id=new&amp;baseline_id=old', pages_html["node"])
        self.assertIn('network/node-reports?report_id=new', pages_html["node"])

    def test_windows_answers_are_separate_and_preserve_all_counts(self):
        record = {"asset": "192.0.2.27", "profile": "test<&>", "before": 103, "after": 105,
                  "matched": 90, "changed": 17, "opposite": 4, "unresolved": 36,
                  "unpaired_before": 13, "unpaired_after": 15}
        outputs, _ = pages(comparison_row("alpha", "1"), windows=[record, dict(record, profile="")])
        for kind in ("task", "html", "pdf_text"):
            with self.subTest(kind=kind):
                text = outputs[kind]
                self.assertEqual(text.count("Сверка сохранённых ответов Windows OVAL"), 1)
                separator = " · " if kind == "pdf_text" else "<small>"
                for value in ("192.0.2.27", "test&lt;&amp;&gt;", "Профиль не указан", "103 → 105",
                              f"90{separator}Иной ответ · 36", f"17{separator}true ↔ false · 4", "13 → 15"):
                    self.assertIn(value, text)
                self.assertNotIn(record["profile"], text)

    def test_empty_windows_table_is_hidden(self):
        outputs, _ = pages(comparison_row("alpha", "1"), windows=[])
        for text in outputs.values():
            self.assertNotIn("Сверка сохранённых ответов Windows OVAL", text)

    def test_incomplete_saved_reports_without_rows_survive_page_and_exports(self):
        issues = [
            {"asset": "192.0.2.100", "side": "before", "declared": 3, "observed": 0, "invalid_rows": False},
            {"asset": "192.0.2.100", "side": "after", "declared": None, "observed": 0, "invalid_rows": True}]
        outputs, _ = pages({"status": "inconclusive"}, windows=[], unpaired=True,
                           coverage={"windows_oval_incomplete": issues})
        for kind in ("task", "html", "pdf_text"):
            with self.subTest(kind=kind):
                text = outputs[kind]
                self.assertEqual(text.count("Сверка сохранённых ответов Windows OVAL"), 1)
                for value in ("192.0.2.100", "ранний запуск", "поздний запуск", "Заявлено строк — 3, доступно — 0",
                              "Заявленное число строк неизвестно", "Повреждён список ответов"):
                    self.assertIn(value, text)
                self.assertNotIn("Профиль не указан", text)
                self.assertNotIn("true ↔ false", text)
                if kind != "pdf_text":
                    self.assertIn('href="#windows-oval-title"', text)
                    self.assertEqual(text.count('id="windows-oval-title"'), 1)

    def test_report_warning_keeps_real_profile_rows_and_a_declared_zero(self):
        issue = {"asset": "192.0.2.100", "side": "after", "declared": 0, "observed": 2, "invalid_rows": False}
        rows = [{"asset": issue["asset"], "profile": name, "before": 1, "after": 1, "matched": 0,
                 "changed": 0, "opposite": 0, "unresolved": 0, "unpaired_before": 1, "unpaired_after": 1}
                for name in ("profile-one", "profile-two")]
        outputs, _ = pages({"status": "inconclusive"}, windows=rows, unpaired=True,
                           coverage={"windows_oval_incomplete": [issue]})
        for kind in ("task", "html", "pdf_text"):
            with self.subTest(kind=kind):
                text = outputs[kind]
                self.assertEqual(text.count("Заявлено строк — 0, доступно — 2"), 1)
                self.assertNotIn("Заявленное число строк неизвестно", text)
                for row in rows:
                    self.assertEqual(text.count(row["profile"]), 1)

    def test_unpaired_windows_answers_are_visible_without_any_findings(self):
        row = comparison_row("alpha", "1")
        before = {"platform": "windows", "report": {"windows_oval": {"results": [row["before"]]}}}
        windows = task_compare.windows_oval_summary("192.0.2.27", before, None, same_scope=True)
        outputs, _ = pages(row, windows=windows, unpaired=True)
        for kind in ("task", "html", "pdf_text"):
            with self.subTest(kind=kind):
                text = outputs[kind]
                self.assertIn("Сверка сохранённых ответов Windows OVAL", text)
                self.assertIn("alpha", text)
                self.assertEqual(text.count("1 → 0"), 2)
                self.assertNotIn(row["id"], text)
                if kind != "pdf_text":
                    self.assertIn('href="#windows-oval-title"', text)
                    self.assertEqual(text.count('id="windows-oval-title"'), 1)

    def test_original_instance_including_one_is_visible_despite_display_renumbering(self):
        profile = "p" * 63
        for instance in ("1", "812345678901234567"):
            row = comparison_row(profile, instance)
            outputs, pdf = pages(row)
            self.assertTrue(pdf.startswith(b"%PDF-"))
            for kind, text in outputs.items():
                with self.subTest(kind=kind, instance=instance):
                    self.assertIn(f"Профиль {profile} · исходный экземпляр {instance}", text)
                    self.assertIn("oval:fixture:def:1", text)
                    self.assertNotIn("экземпляр 41", text)
                    self.assertNotIn("экземпляр 73", text)

    def test_single_report_uses_source_instance_and_escapes_text(self):
        original = comparison_row("alpha", "7")["after"]
        profile = "beta<&>profile"
        row = dict(original, source_profile=profile, status="inconclusive", reason="missing")
        outputs, _ = pages(row)
        for kind in ("task", "html", "pdf_text"):
            with self.subTest(kind=kind):
                text = outputs[kind]
                self.assertIn(f"Профиль {escape(profile)} · исходный экземпляр 7", text)
                self.assertNotIn(profile, text)
                self.assertNotIn("экземпляр 73", text)

    def test_without_profile_preserves_legacy_node_numbering(self):
        row = comparison_row("alpha", "1")
        del row["source_profile"]
        for instance in ("1", "3"):
            outputs, _ = pages(dict(row, instance=instance))
            self.assertEqual("Экземпляр " + instance in outputs["node"], instance != "1")
            for kind, text in outputs.items():
                with self.subTest(kind=kind, instance=instance):
                    self.assertNotIn("исходный экземпляр", text)
                    self.assertNotIn("Профиль ", text)
                    self.assertNotIn("Сверка сохранённых ответов Windows OVAL", text)
