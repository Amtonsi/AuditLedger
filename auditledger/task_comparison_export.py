"""Формирует сравнение двух сохранённых запусков с исходными материалами."""

from datetime import timezone
from html import escape
from io import BytesIO

from jinja2 import Environment, PackageLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import KeepTogether, LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle

from . import coverage, managed_inventory, oval_compare, report_theme
from .oval_export import pdf_font


def _export_run(run):
    """Use the same instant as the native UTC server, never infer a missing zone."""
    created = run["created_at"]
    if created.utcoffset() is None:
        return run
    return {**run, "created_at": created.astimezone(timezone.utc)}


def _source(evidence, side):
    kind = evidence.get("time_kind", "recorded")
    label = {"observed": "Время сбора", "received": "Снимок принят",
             "recorded": "Время в отчёте"}.get(kind)
    stamp = evidence.get("captured_at")
    if not label:
        time_text = "Время сбора не подтверждено"
    else:
        time_text = f"{label} · {stamp}" if stamp else ""
    return {**evidence, "source_side": side, "time_text": time_text}


def context(delta, older, newer):
    collected = {key: value[1] for key, value in coverage.STATUSES.items()}
    if delta.get("managed"):
        collected.update(managed_inventory.LABELS)
    sources = {}
    for row in delta["findings"]:
        for side, label in (("before", "Ранний запуск"), ("after", "Поздний запуск")):
            evidence = row.get(side + "_provenance")
            if not evidence or not evidence.get("id"):
                continue
            key = evidence["id"]
            if key not in sources:
                sources[key] = _source(evidence, label)
            elif sources[key]["source_side"] != label:
                sources[key]["source_side"] = "Оба запуска"
    return {"delta": delta, "older": _export_run(older), "newer": _export_run(newer), "sources": list(sources.values()),
            "statuses": oval_compare.LABELS, "coverage_labels": collected,
            "empty_findings": ("Вывод об отсутствии изменений сделать нельзя." if delta.get("windows_audit_incomplete") else
                               "В сопоставленных данных изменений находок не обнаружено." if delta["paired"] else
                               "В сохранённых данных нет сопоставимых пар снимков или отчётов.")}


def render(delta, older, newer, format):
    data = context(delta, older, newer)
    if format == "html":
        env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape())
        return env.get_template("task_compare_export.html").render(**data)
    return render_pdf(**data)


def render_pdf(delta, older, newer, sources, statuses, coverage_labels, empty_findings):
    output = BytesIO()
    body = ParagraphStyle("body", fontName=pdf_font(), fontSize=9, leading=12, spaceAfter=3, textColor=report_theme.INK)
    title = ParagraphStyle("title", parent=body, fontSize=19, leading=24, spaceAfter=9, **report_theme.TITLE_STYLE)
    header = ParagraphStyle("header", parent=body, textColor=colors.white)

    def paragraph(value, style=body):
        return Paragraph(escape(str(value)), style)

    def table(columns, rows, widths, *, compact=False, whole_rows=False):
        parts = [[paragraph(key, header) for key in columns]]
        parts.extend([paragraph(value) for value in row] for row in rows)
        result = LongTable(parts, colWidths=widths, repeatRows=1, splitInRow=0 if whole_rows else 1)
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), report_theme.GRAPHITE),
            ("LINEBELOW", (0, 0), (-1, 0), 1, report_theme.GOLD),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), (colors.white, report_theme.STRIPE)),
        ]))
        if compact:
            result.setStyle(TableStyle([
                ("TOPPADDING", (0, 1), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 2),
            ]))
        return result

    story = [paragraph("Сравнение запусков AuditLedger", title)]
    for name, run in (("Ранний запуск", older), ("Поздний запуск", newer)):
        story.append(paragraph(f"{name} · {run['name']}"))
        story.append(paragraph(f"{run['created_at'].isoformat(timespec='seconds')} · {run['id']}"))
    if delta["paired"] or delta["findings"]:
        story.append(paragraph(" · ".join(f"{statuses[key][1]} {delta['oval'].get(key, 0)}"
                                         for key in ("introduced", "resolved", "inconclusive", "persistent"))))
    if not delta["same_scope"]:
        story.append(paragraph("Области или параметры запусков различаются."))
    if not delta["complete"]:
        story.append(paragraph("Один из запусков содержит неполные данные об области проверки."))
    if delta["skipped"]:
        story.append(paragraph(f"Пар с отсутствующими или несопоставимыми данными · {delta['skipped']}"))
    if delta["nodes"]:
        story.extend((Spacer(1, 9), paragraph("Изменения покрытия")))
        story.append(table(("Узел", "Ранний запуск", "Поздний запуск"),
                           [(row["asset"], coverage_labels.get(row["before"], row["before"] or "Нет данных"),
                             coverage_labels.get(row["after"], row["after"] or "Нет данных")) for row in delta["nodes"]],
                           (118, 189, 189)))
    story.extend((Spacer(1, 9), paragraph("Изменения находок")))
    if damaged := delta.get("windows_audit_incomplete"):
        story.append(paragraph("Часть сведений о находках повреждена. Число затронутых снимков. "
                               f"Ранний запуск — {damaged['before']}, поздний — {damaged['after']}. "
                               "Показаны только доступные сведения."))
    if delta["findings"]:
        findings = []
        for row in delta["findings"]:
            versions = " → ".join(str(row.get(side + "_version") or "—") for side in ("before", "after"))
            ids = " → ".join((row.get(side + "_provenance") or {}).get("id", "—") for side in ("before", "after"))
            identification = ", ".join(row["references"]) or row["id"]
            finding = f"{identification} · {row['title'] or row['id']} · {versions}"
            if profile := row.get("source_profile"):
                if row["references"] and row["title"] and row["title"] != row["id"]:
                    finding += f" · {row['id']}"
                finding += f" · Профиль {profile}"
                if instance := row.get("source_instance") or row.get("instance"):
                    finding += f" · исходный экземпляр {instance}"
            findings.append((row["asset"], finding,
                             f"{statuses[row['status']][1]} · {row['reason']}", ids))
        story.append(table(("Узел", "Находка и версии", "Результат и основание", "Идентификаторы источников"), findings,
                           (70, 116, 134, 176)))
    else:
        story.append(paragraph(empty_findings))
    if delta["finding_count"] > len(delta["findings"]):
        story.append(paragraph(f"Показано {len(delta['findings'])} из {delta['finding_count']} изменений."))
    comparisons = delta.get("windows_oval_comparison")
    incomplete = delta.get("windows_oval_incomplete", [])
    if comparisons or incomplete:
        story.extend((Spacer(1, 9), paragraph("Сверка сохранённых ответов Windows OVAL")))
    for issue in incomplete:
        side = "ранний запуск" if issue["side"] == "before" else "поздний запуск"
        if issue.get("invalid_section"):
            story.append(paragraph(f"Повреждён раздел Windows OVAL. {issue['asset']} · {side}. "
                                   "Число ответов установить нельзя."))
            continue
        declared = (f"Заявлено строк — {issue['declared']}" if issue["declared"] is not None
                    else "Заявленное число строк неизвестно")
        detail = " Повреждён список ответов." if issue["invalid_rows"] else ""
        story.append(paragraph(f"Неполный отчёт Windows OVAL. {issue['asset']} · {side}. "
                               f"{declared}, доступно — {issue['observed']}.{detail}"))
    if comparisons:
        quality = delta.get("windows_oval_quality")
        if quality:
            start = len(story)
            story.append(paragraph("Как изменились ответы"))
            if quality["matched"]:
                detail = ""
                if quality["to_unknown"] and "unknown_after_true" in quality:
                    detail = (f" Переходов в unknown из true — {quality['unknown_after_true']}, "
                              f"из false — {quality['unknown_after_false']}.")
                story.append(paragraph(
                    f"Совпало {quality['equal']} из {quality['matched']} пар. Одинаковые true или false — "
                    f"{quality['boolean_equal']}. В обоих запусках unknown — {quality['same_unknown']}. "
                    f"Противоположных ответов — {quality['opposite']}. После true или false стало "
                    f"unknown — {quality['to_unknown']}, not evaluated — {quality['to_not_evaluated']}.{detail}"
                ))
                summary = quality.get("true_answers")
                if summary and (summary["before"] or summary["after"]):
                    destinations = ", ".join(f"{d['state']} — {d['count']}" for d in summary["destinations"])
                    suffix = f" ({destinations})" if destinations else ""
                    story.append(paragraph(
                        f"Ответы true в сопоставленных парах. В раннем запуске — {summary['before']}, "
                        f"в позднем — {summary['after']}. Сохранили true — {summary['kept']}, "
                        f"перешли в true — {summary['gained']}. Переходов из true — {summary['changed']}{suffix}."
                    ))
                story.append(paragraph("Число пар по всем профилям. Строка — ранний запуск, столбец — поздний."))
                story.append(table(
                    ("Ранее / позже", *quality["columns"]),
                    [(row["state"], *row["cells"]) for row in quality["matrix"]],
                    (84, 43, 48, 72, 51, 98, 100), compact=True))
            else:
                story.append(paragraph("Нет сопоставимых ответов Windows OVAL. Оценить изменения нельзя."))
            # These blocks are bounded by six states and nine reasons. Do not
            # strand their captions or split a small matrix across two pages.
            story[start:] = [KeepTogether(story[start:])]
            if quality["matched"] and quality.get("timing"):
                start = len(story)
                story.append(paragraph("Когда собраны данные"))
                story.append(paragraph("Сравниваем время сбора из снимков. Время загрузки отчёта не учитываем. "
                                       "Повторную оценку одного снимка учитываем отдельно. "
                                       "Разные даты сами по себе не подтверждают независимый сбор."))
                story.append(table(
                    ("Исходные данные", "Пар ответов", "Из них изменилось"),
                    [(row["label"], row["matched"], row["changed"]) for row in quality["timing"]],
                    (276, 100, 120), compact=True))
                story[start:] = [KeepTogether(story[start:])]
            if quality["excluded"]:
                start = len(story)
                story.append(paragraph("Почему строки остались без пары"))
                story.append(table(
                    ("Причина", "Ранний запуск", "Поздний запуск"),
                    [(row["label"], row["before"], row["after"]) for row in quality["excluded"]],
                    (296, 100, 100), compact=True))
                story[start:] = [KeepTogether(story[start:])]
            profile_start = len(story)
            story.append(paragraph("По узлам и профилям"))
        story.append(paragraph("Стрелка → показывает число ответов в раннем и позднем запусках. "
                               "Ответы Windows OVAL учитываются отдельно от БДУ и CVE. "
                               "Изменение ответа само по себе не подтверждает появление или устранение уязвимости."))
        story.append(table(
            ("Узел и профиль", "Ответы", "Сопоставлено", "Изменилось", "Без пары"),
            [(f"{row['asset']} · {row['profile'] or 'Профиль не указан'}",
              f"{row['before']} → {row['after']}",
              f"{row['matched']} · Иной ответ · {row['unresolved']}",
              f"{row['changed']} · true ↔ false · {row['opposite']}",
              f"{row['unpaired_before']} → {row['unpaired_after']}") for row in comparisons],
            # A profile row only contains a host, a bounded profile and counters.
            # Let it move to the next page. Free-form findings may still span pages.
            (124, 82, 104, 104, 82), whole_rows=True))
        story.append(paragraph("«Иной ответ» означает, что хотя бы один результат в паре отличается от true и false. "
                               "Такие пары тоже могут измениться. Без пары остаются в том числе несовместимые "
                               "и неоднозначные записи."))
        if quality and len(comparisons) <= 3:
            story[profile_start:] = [KeepTogether(story[profile_start:])]
    if sources:
        for index, item in enumerate(sources):
            block = [Spacer(1, 9)]
            if not index:
                block.append(paragraph("Происхождение данных"))
            block.append(paragraph(f"{item['source_side']} · {item['id']}"))
            if item["time_text"]:
                block.append(paragraph(item["time_text"]))
            for key, label in (("sha256", "SHA-256"), ("origin_id", "Исходный снимок")):
                if item.get(key):
                    block.append(paragraph(f"{label} · {item[key]}"))
            for name, revision in sorted(item.get("revisions", {}).items()):
                if revision:
                    block.append(paragraph(f"{name.upper()} · {revision}"))
            story.append(KeepTogether(block))
    SimpleDocTemplate(output, pagesize=A4, leftMargin=42, rightMargin=42, title="Сравнение запусков AuditLedger").build(story)
    return output.getvalue()
