"""Экспортирует сохранённый отчёт узла, используя нормализованные результаты, хранящиеся в AuditLedger."""

import os
import re
from functools import cache
from io import BytesIO
from pathlib import Path
from xml.etree.ElementTree import Element, SubElement, indent, tostring
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate

from . import report_theme
from .oval import EVALUATION_REASONS, RESULT_LABELS, is_vulnerability


MEDIA_TYPES = {"pdf": "application/pdf", "xml": "application/xml", "html": "text/html"}
INVALID_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
MODES = {
    "altex-recorded": "ALTEX по сохранённым характеристикам",
    "windows-recorded": "Windows OVAL по сохранённым характеристикам",
    "windows-targeted": "Точечная оценка Windows OVAL",
    "imported-with-definitions": "Импорт готового результата с метаданными подписанных определений",
}


def report_context(saved):
    report = saved["report"]
    evaluation = report.get("evaluation") or {}
    coverage = evaluation.get("coverage")
    details = (coverage or {}).get("diagnostics")
    signature = evaluation.get("signature") or {}
    collector = saved.get("collector_evidence") or {}
    mode = evaluation.get("mode", "")
    targeted = evaluation.get("targeted") or {}
    metadata = [
        ("asset", "Узел", saved["asset"]),
        ("platform", "Платформа", {"windows": "Windows", "linux": "Linux"}[saved["platform"]]),
        ("os", "Операционная система", report.get("os")),
        ("host", "Имя в отчёте", report.get("host")),
        ("addresses", "Адреса из отчёта", ", ".join(report.get("addresses") or [])),
        ("source", "Источник", saved["source_name"]),
        ("engine", "Средство проверки", report.get("engine")),
        ("schema", "Версия OVAL", report.get("schema")),
        ("completed_at", "Время по отчёту", report.get("completed_at")),
        ("created_at", "Сохранён в проекте", saved["created_at"].isoformat(timespec="seconds")),
        ("input_sha256", "SHA-256 отчёта OVAL", saved["input_sha256"]),
        ("mode", "Режим обработки", MODES.get(mode, mode)),
        ("facts_at", "Время сбора фактов", evaluation.get("facts_at")),
        ("facts_sha256", "SHA-256 характеристик", evaluation.get("facts_sha256")),
        ("definitions_sha256", "SHA-256 определений", evaluation.get("definitions_sha256")),
        ("origin_report_id", "Исходный отчёт", targeted.get("origin_report_id")),
        ("supplemental_at", "Время точечного сбора", targeted.get("collected_at")),
        ("supplemental_sha256", "SHA-256 дополнительных фактов", targeted.get("evidence_sha256") if targeted.get("evidence") else None),
        ("supplemental_facts", "Собрано дополнительных фактов",
         f"{targeted['collected']} из {targeted['requested']}" if targeted else None),
        ("coverage", "Покрытие объектов OVAL", f"{coverage['available']} доступны · "
         f"{coverage['incomplete']} неполны · {coverage['missing']} без записи в снимке" if coverage else None),
        ("object_statuses", "Результаты сбора",
         f"Подтверждено отсутствие {details.get('confirmed_absent', 0)} · неприменимо {details.get('not_applicable', 0)} · "
         f"ошибки сбора {details.get('error', 0)} · не собрано {details.get('not_collected', 0)} · "
         f"частичные данные {details.get('partial', 0)}" if details else None),
        ("object_links", "Ссылки в сообщениях об ошибках",
         f"На отсутствующий объект {details.get('mentions_absence', 0)} · "
         f"на другой объект с ошибкой {details.get('mentions_error', 0)}"
         if details and (details.get("mentions_absence") or details.get("mentions_error")) else None),
        ("signature_algorithm", "Алгоритм проверенной подписи", signature.get("algorithm")),
        ("signature_key_bits", "Размер ключа подписи, бит", signature.get("key_bits")),
        ("spki_sha256", "SHA-256 открытого ключа", signature.get("spki_sha256")),
        ("oval_profile", "Профиль правил OVAL", signature.get("profile")),
        ("oval_signer", "SHA-256 ключа профиля Ed25519", signature.get("sha256")),
        ("oval_source_sha256", "SHA-256 исходного ZIP ФСТЭК", signature.get("source_sha256")),
        ("oval_verification", "Проверка происхождения OVAL", signature.get("verification")),
        ("collector_name", "Сборщик с проверенной подписью", collector.get("name")),
        ("collector_signed_at", "Время подписи сборщика", collector.get("signed_at")),
        ("collector_public_key_sha256", "SHA-256 ключа сборщика Ed25519", collector.get("fingerprint")),
        ("collector_input_sha256", "SHA-256 подписанного файла", collector.get("sha256")),
    ]
    counts = report["counts"]
    labels = {key: label for key, (_, label) in RESULT_LABELS.items()}
    count_labels = {**labels, "unclassified": "Без класса", "non_vulnerability": "Другой класс"}
    return {
        "id": str(saved["id"]),
        "title": f"Отчёт OVAL · {saved['asset']}",
        "metadata": [(key, label, str(value)) for key, label, value in metadata if value not in (None, "")],
        "total": report["total"],
        "counts": [(key, label, counts[key]) for key, label in count_labels.items() if counts.get(key)],
        "results": sorted((row for row in report["results"] if is_vulnerability(row)),
                          key=lambda row: row["result"] != "true"),
        "supporting_results": [row for row in report["results"] if not is_vulnerability(row)],
        "policy_results": report.get("policy_results", []),
        "labels": labels,
        "reasons": EVALUATION_REASONS,
    }


def render_xml(report):
    root = Element("auditledger_node_report", version="1", id=report["id"])
    metadata = SubElement(root, "metadata")
    for key, _, value in report["metadata"]:
        SubElement(metadata, key).text = INVALID_XML.sub("\ufffd", value)
    counts = SubElement(root, "counts", total=str(report["total"]))
    for key, _, value in report["counts"]:
        SubElement(counts, "count", status=key).text = str(value)
    for group in ("results", "supporting_results"):
        rows = report.get(group, ())
        if group == "supporting_results" and not rows:
            continue
        target = SubElement(root, group)
        for row in rows:
            result = SubElement(target, "result", id=row["id"], version=row["version"], instance=row["instance"],
                                status=row["result"])
            if not is_vulnerability(row):
                result.set("class", INVALID_XML.sub("\ufffd", row["class"]))
            if row["title"]:
                SubElement(result, "title").text = INVALID_XML.sub("\ufffd", row["title"])
            for identifier in row["references"]:
                SubElement(result, "reference", id=identifier)
            for field in ("description", "remediation", "severity", "cvss"):
                if row.get(field):
                    SubElement(result, field).text = INVALID_XML.sub("\ufffd", row[field])
            for product in row.get("products", []):
                SubElement(result, "product").text = INVALID_XML.sub("\ufffd", product)
            for test in row["tests"]:
                attributes = {"reason": test["reason"]} if test.get("reason") else {}
                SubElement(result, "criterion", id=test["id"], status=test["result"], **attributes)
    if report["policy_results"]:
        policies = SubElement(root, "policy_results")
        for row in report["policy_results"]:
            result = SubElement(policies, "result", id=row["id"], version=row["version"],
                                instance=row["instance"], status=row["result"], **{"class": row["class"]})
            SubElement(result, "title").text = INVALID_XML.sub("\ufffd", row["title"])
            for identifier in row["references"]:
                SubElement(result, "reference", id=identifier)
    indent(root)
    return tostring(root, encoding="utf-8", xml_declaration=True)


@cache
def pdf_font():
    windows_fonts = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
    candidates = (
        windows_fonts / "arial.ttf",
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf"),
        Path("/usr/share/fonts/dejavu/DejaVuSans.ttf"),
        Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
    )
    for font in candidates:
        if font.is_file():
            name = "AuditLedgerSans"
            pdfmetrics.registerFont(TTFont(name, str(font)))
            return name
    raise FileNotFoundError("Arial или DejaVu Sans")


def pdf_story(report):
    font = pdf_font()
    base = ParagraphStyle("body", fontName=font, fontSize=10, leading=14, textColor=report_theme.INK, spaceAfter=3)
    title = ParagraphStyle("title", parent=base, fontSize=20, leading=25, spaceAfter=14, **report_theme.TITLE_STYLE)
    section = ParagraphStyle("section", parent=base, textColor=report_theme.GRAPHITE, fontSize=13, leading=18,
                             spaceBefore=13, spaceAfter=5, keepWithNext=True)
    finding = ParagraphStyle("finding", parent=base, textColor=report_theme.LINK, fontSize=11, leading=15,
                             spaceBefore=10, keepWithNext=True)
    detail = ParagraphStyle("detail", parent=base, fontSize=9, leading=12, leftIndent=10)
    story = [Paragraph(escape(report["title"]), title)]
    for _, label, value in report["metadata"]:
        story.append(Paragraph(escape(f"{label} · {value}"), base))
    story.append(Paragraph(f"Результатов OVAL · {report['total']}", section))
    for _, label, count in report["counts"]:
        story.append(Paragraph(escape(f"{label} · {count}"), base))
    story.append(Paragraph("Проверки уязвимостей", section))
    if not report["results"]:
        story.append(Paragraph("В отчёте нет результатов класса «уязвимость».", base))
    for row in report["results"]:
        name = row["title"] or row["id"]
        reference = f"{row['id']} · " if row["title"] else ""
        outcome = report["labels"][row["result"]]
        version = f"версия {row['version']} · экземпляр {row['instance']}"
        story.append(Paragraph(escape(name), finding))
        story.append(Paragraph(escape(f"{reference}{version} · {outcome}"), base))
        if row["references"]:
            story.append(Paragraph(escape(", ".join(row["references"])), detail))
        for key, label in (("severity", "Уровень"), ("cvss", "CVSS"), ("description", "Описание"),
                           ("remediation", "Устранение")):
            if row.get(key):
                story.append(Paragraph(escape(f"{label} · {row[key]}"), detail))
        for test in row["tests"]:
            reason = test.get("reason") or ""
            description = report["reasons"].get(reason, "")
            if test["result"] == "unknown":
                description = report["reasons"].get("unknown." + reason, description)
            criterion = f"{test['id']} · {test['result']}"
            if description:
                criterion += f" · {description}"
            story.append(Paragraph(escape(criterion), detail))
    if report.get("supporting_results"):
        story.append(Paragraph("Вспомогательные определения OVAL", section))
        for row in report["supporting_results"]:
            source = f"{row['id']} · версия {row['version']} · экземпляр {row['instance']}"
            story.append(Paragraph(escape(f"{source} · {row['class']} · {row['result']}"), base))
    if report["policy_results"]:
        story.append(Paragraph("Исправления и конфигурация", section))
        for row in report["policy_results"]:
            story.append(Paragraph(escape(row["title"] or row["id"]), finding))
            story.append(Paragraph(escape(f"{row['class_label']} · {row['label']}"), base))
            if row["references"]:
                story.append(Paragraph(escape(", ".join(row["references"])), detail))
    if packages := report.get("packages"):
        story.append(Paragraph("Инвентаризация пакетов", section))
        for row in packages:
            line = f"{row['name']} · {row['version']} · {row['architecture']}"
            story.append(Paragraph(escape(line), base))

    return story


def render_pdf(report):
    font = pdf_font()

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont(font, 9)
        canvas.setFillColor(report_theme.MUTED)
        canvas.drawString(document.leftMargin, 28, "AuditLedger")
        canvas.drawRightString(A4[0] - document.rightMargin, 28, f"Страница {document.page}")
        canvas.restoreState()

    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=A4, leftMargin=46, rightMargin=46, topMargin=44,
                                 bottomMargin=48, title=report["title"], author="AuditLedger")
    document.build(pdf_story(report), onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
