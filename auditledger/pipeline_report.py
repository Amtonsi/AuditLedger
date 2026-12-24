"""Экспортирует сохранённые результаты одного запуска импорта и оценки."""

from datetime import timezone
from html import escape
from io import BytesIO
from pathlib import Path
from xml.etree.ElementTree import Element, SubElement, indent, tostring

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate

from .oval_export import INVALID_XML, pdf_font
from .oval_export import MEDIA_TYPES as MEDIA_TYPES
from .coverage import STATUSES
from . import report_templates, report_theme


STAGES = {"expected": "Источников в задании", "processed": "Обработано", "imported": "Подтверждён импорт",
          "evaluated": "Оценено сервером", "accepted_from_collector": "Готовых оценок от сборщика",
          "reports": "Сохранено отчётов", "failed": "Источников с ошибками"}


def render(saved, format, *, template=None, findings=()):
    result = saved["result"]
    payload = saved["payload"]
    template = template if format != "xml" else None
    sections = set(template["sections"]) if template else {"nodes", "catalogs"}
    title = "Сводный отчёт · " + (payload.get("name") or "Снимки из папки")
    folder = payload.get("folder")
    scope = payload.get("scope") or (f"Папка «{folder}»" if folder else "Весь проект")
    fields = [("Запуск", str(saved["id"])), ("Начат", saved["started_at"].astimezone(timezone.utc).isoformat(timespec="seconds")),
              ("Завершён", saved["finished_at"].astimezone(timezone.utc).isoformat(timespec="seconds")),
              ("Область", scope)]
    if "catalogs" in sections:
        fields.extend((f"Редакция {name.upper()}", revision) for name, revision in sorted(result.get("catalogs", {}).items()))
    if template:
        fields.append(("Оформление", report_templates.template_note(template)))
    counts = [(key, result["stages"][key]) for key in STAGES] if "stages" in result else list(result["counts"].items())
    labels = STAGES if "stages" in result else {key: value[1] for key, value in STATUSES.items()}
    outcomes = result.get("outcomes", [])
    warnings = result.get("warnings", [])
    rows = [(row["asset"], row["source"], label(row), row["message"]) for row in outcomes]
    if not outcomes:
        rows = [(asset, "", labels.get(status, status), "") for asset, status in result.get("node_states", {}).items()]
    if "nodes" not in sections:
        rows = []
    if format == "xml":
        root = Element("auditledger_task_report", version="1", id=str(saved["id"]))
        SubElement(root, "title").text = clean(title)
        for key, value in fields:
            SubElement(root, "field", name=key).text = clean(value)
        for key, count in counts:
            SubElement(root, "count", stage=key).text = str(count)
        for warning in warnings:
            SubElement(root, "warning").text = clean(warning)
        for row in outcomes:
            stages = {key: str(row[key]).lower() for key in ("imported", "evaluated") if key in row}
            if "origin" in row:
                stages["origin"] = row["origin"]
            node = SubElement(root, "node", asset=clean(row["asset"]), source=clean(row["source"]),
                              status=str(row["status"]), **stages)
            if row["link"]:
                SubElement(node, "report_link").text = row["link"]
            if row["message"]:
                SubElement(node, "message").text = clean(row["message"])
        if not outcomes:
            for asset, status in result.get("node_states", {}).items():
                SubElement(root, "node", asset=clean(asset), status=clean(status))
        indent(root)
        return tostring(root, encoding="utf-8", xml_declaration=True)
    if format == "html":
        def table(title, header, data):
            headings = "".join(f'<th scope="col">{label}</th>' for label in header)
            body = "".join("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in row) + "</tr>" for row in data)
            return f"<h2>{title}</h2><table><thead><tr>{headings}</tr></thead><tbody>{body}</tbody></table>"

        nodes = table("Результаты по узлам", ("Узел", "Источник", "Результат", "Подробности"), rows) if "nodes" in sections else ""
        details = ""
        if "findings" in sections:
            details = (table("Подробные находки", ("Узел", "Идентификаторы", "Определение", "Опасность"), findings)
                       if findings else "<h2>Подробные находки</h2><p>Нет сохранённых находок по этому фильтру.</p>")
        metrics = "".join(f"<dt>{escape(key)}</dt><dd>{escape(str(value))}</dd>"
                          for key, value in [*fields, *((labels.get(key, key), count) for key, count in counts)])
        notices = ("<h2>Предупреждения</h2><ul>" + "".join(f"<li>{escape(warning)}</li>" for warning in warnings)
                   + "</ul>") if warnings else ""
        palette = Path(__file__).with_name("templates").joinpath("_report_theme.html").read_text(encoding="utf-8")
        return f"""<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{escape(title)}</title>
<style>
{palette}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; color: var(--report-ink); background: var(--report-paper); font: 16px/1.5 system-ui, sans-serif; }}
  main {{ max-width: 70rem; margin: auto; padding: 1.5rem 1rem; }}
  h1 {{ margin-top: 0; padding: 1.1rem; background: var(--report-graphite); color: white;
        border-bottom: 4px solid var(--report-gold); font-size: clamp(1.5rem, 4vw, 2.5rem); overflow-wrap: anywhere; }}
  dl {{ display: grid; grid-template-columns: minmax(9rem, 1fr) minmax(0, 3fr); gap: .3rem 1rem;
        padding: 1rem; border: 1px solid var(--report-line); background: white; }}
  dt {{ color: var(--report-muted); }}
  dd {{ margin: 0; overflow-wrap: anywhere; }}
  table {{ width: 100%; border-collapse: collapse; table-layout: fixed; background: white; }}
  th, td {{ text-align: left; vertical-align: top; padding: .65rem; overflow-wrap: anywhere; }}
  thead {{ background: var(--report-graphite); color: white; }}
  tbody tr:nth-child(even) {{ background: var(--report-stripe); }}
  @media (max-width: 32rem) {{ dl {{ grid-template-columns: 1fr; }} dd {{ margin-bottom: .4rem; }} }}
</style>
<main><h1>{escape(title)}</h1><dl>{metrics}</dl>{notices}{nodes}{details}</main></html>"""
    output = BytesIO()
    base = ParagraphStyle("text", fontName=pdf_font(), fontSize=10, leading=15, spaceAfter=4, textColor=report_theme.INK)
    heading = ParagraphStyle("title", parent=base, fontSize=18, leading=22, spaceAfter=12, **report_theme.TITLE_STYLE)
    story = [Paragraph(escape(title), heading)]
    lines = [*(f"{key} · {value}" for key, value in fields), *(f"{labels.get(key, key)} · {count}" for key, count in counts),
             *(" · ".join(filter(None, row)) for row in rows)]
    if warnings:
        lines += ["Предупреждения", *warnings]
    if "findings" in sections:
        lines += ["Подробные находки", *(" · ".join(filter(None, row)) for row in findings)]
        if not findings:
            lines.append("Нет сохранённых находок по этому фильтру.")
    story.extend(Paragraph(escape(clean(line)), base) for line in lines)
    SimpleDocTemplate(output, pagesize=A4, title=title, author="AuditLedger").build(story)
    return output.getvalue()


def clean(value):
    return INVALID_XML.sub("\ufffd", value)


def label(row):
    if "evaluated" not in row:
        return "Отчёт принят" if row["link"] else "Отчёт не получен"
    if row["evaluated"]:
        return "Оценено сервером"
    if row["link"]:
        return "Принята оценка сборщика"
    return "Импорт подтверждён, оценка завершилась ошибкой" if row["imported"] else "Ошибка импорта"
