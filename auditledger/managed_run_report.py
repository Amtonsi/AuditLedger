"""Экспортирует запуск управляемой инвентаризации и сохранённые отчёты узлов."""

from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
import json
from xml.etree.ElementTree import Element, SubElement, indent, tostring
from xml.sax.saxutils import escape

from jinja2 import Environment, PackageLoader, select_autoescape
from reportlab.graphics.shapes import Drawing, Rect
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, TableStyle

from .managed_inventory import LABELS
from .oval_export import INVALID_XML, pdf_font
from . import endpoint_agents, managed_audit_report, oval, report_templates, report_theme


COLLECTION_BANDS = (("Полный сбор", "#F4CB35"), ("Частичный сбор", "#5B5D60"), ("Без снимка", "#BBB8AC"))
APPLICABILITY = {"confirmed": "Подтверждено", "probable": "Вероятно", "insufficient": "Недостаточно данных",
                 "not_applicable": "Неприменимо"}
SERVICE_FACT_LABELS = {"description": "Описание", "object_id": "OID объекта",
                       "uptime": "Время работы", "name": "Имя устройства"}
SERVICE_KIND_LABELS = {"snmpv1": "SNMPv1", "snmpv2c": "SNMPv2c", "snmpv3": "SNMPv3"}


def summarize(operation, snapshots, template=None):
    run = operation["result"]["managed_inventory"]
    sections = set(template["sections"]) if template else {"nodes", "services", "catalogs"}
    by_asset = {row["asset"]: row for row in snapshots}
    outcomes = {row["asset"]: row for row in run["outcomes"]}
    for host in run.get("hosts", []):
        outcomes.setdefault(host["asset"], {**host, "status": "not_processed"})
    nodes, findings = [], []
    for asset, node in outcomes.items():
        snapshot = by_asset.get(asset)
        report = snapshot["report"] if snapshot else {}
        audit = report.get("audit", {})
        linux_oval = report.get("linux_oval")
        linux_cpe = report.get("linux_cpe") or {}
        versions_evaluated = audit.get("catalog_status") == "evaluated"
        cpe_evaluated = linux_cpe.get("status") == "evaluated"
        cves = audit.get("vulnerability_matches", [])
        bdu = audit.get("bdu_only", [])
        grouped = cves + bdu
        selected = [item for item in grouped if report_templates.selected_level(item, template)]
        probable = [item for item in linux_cpe.get("findings", ()) if report_templates.selected_level(item, template)]
        linux_findings = [item for item in (linux_oval or {}).get("results", ()) if oval.is_vulnerability(item)
                          and item.get("result") == "true" and report_templates.selected_level(item, template)]
        if "findings" in sections:
            for item in selected + linux_findings + probable:
                identifiers = dict.fromkeys(((item.get("primary_bdu") or {}).get("id"),
                                             item["id"], *item.get("references", ())))
                applicability = (item.get("applicability") or {}).get("status") or item.get("status")
                findings.append({"asset": asset, "identifiers": ", ".join(key for key in identifiers if key),
                                 "title": item.get("title") or item.get("product") or item["id"],
                                 "version": item.get("version", "—"), "severity": report_templates.severity_level(item),
                                 "applicability": APPLICABILITY.get(applicability, "")})
        severity_findings = linux_findings if linux_oval else selected
        counts = Counter(report_templates.severity_level(item) for item in severity_findings)
        evaluation = "Сопоставление версий" if versions_evaluated else (
            "Частичная оценка" if grouped else "Без оценки")
        if linux_oval:
            evaluation = "OVAL · " + linux_oval["profile"]
        elif cpe_evaluated:
            evaluation = f"Сопоставление CPE · вероятных {len(probable)}"
        report_path = (f"/projects/{operation['project_id']}/network/managed-inventory?report={snapshot['id']}"
                       if snapshot and operation.get("project_id") else None)
        notes = [node.get("detail", ""), endpoint_agents.STATES.get(node.get("agent_status"), "")]
        for channel, key, transport in (("WinRM HTTPS", "winrm_status", "winrm"), ("OpenSSH", "ssh_status", "ssh")):
            if node.get(key) in ("unavailable", "denied") and node.get("transport") != transport:
                notes.append(f"{channel} · {LABELS[node[key]]}")
        nodes.append({
            "asset": asset, "hostname": node["hostname"], "os": report.get("os") or node.get("platform") or "—",
            "status": node["status"],
            "collection": LABELS.get(node["status"], "Сбор не начат"),
            "detail": " · ".join(filter(None, notes)),
            "software": len(report.get("software", [])) if snapshot else None,
            "evaluation": evaluation if snapshot else "—",
            "evaluated": bool(linux_oval) or versions_evaluated or cpe_evaluated,
            "findings": (len(linux_findings) if template and template["severities"] else linux_oval["counts"].get("true", 0))
            if linux_oval else (len(probable) if cpe_evaluated else
                                len(selected) if evaluation != "Без оценки" else None),
            "critical": None if linux_cpe else counts["critical"],
            "high": None if linux_cpe else counts["high"], "link": report_path,
            "snapshot": snapshot if template is None else None,
            "anchor": f"snapshot-{snapshot['id']}" if template is None and snapshot else None,
        })
    nodes.sort(key=lambda node: (-(node["critical"] or 0), -(node["high"] or 0),
                                 -(node["findings"] or 0), node["findings"] is not None, node["asset"]))
    rank = {level: index for index, level in enumerate(report_templates.SEVERITIES)}
    findings.sort(key=lambda item: (rank.get(item["severity"], rank["unknown"]), item["asset"], item["identifiers"]))
    assessed = [node for node in nodes if node["findings"] is not None]
    inventory = [node for node in nodes if node["software"] is not None]
    complete = sum(node["status"] == "complete" for node in inventory)
    coverage_chart = [(*band, count) for band, count in zip(COLLECTION_BANDS,
                       (complete, len(inventory) - complete, len(nodes) - len(inventory)))]
    reassessed = bool(run.get("origin_snapshot_id"))
    services = [
        {**row, "kind_label": SERVICE_KIND_LABELS.get(row["kind"], row["kind"].upper()),
         "status_label": LABELS.get(row["status"], row["status"]),
         "fact_rows": [(key, SERVICE_FACT_LABELS.get(key, key), value) for key, value in row.get("facts", {}).items()]}
        for row in run.get("services", [])
    ] if "services" in sections else []
    return {
        "title": ("Повторная оценка · " if reassessed else "Сетевой аудит · ")
                 + (operation["payload"].get("name") or run["group"]),
        "demo": operation.get("demo", False),
        "fields": [("Область", operation["payload"].get("scope") or "—"),
                   ("Группа", run["group"]),
                   ("Исходный снимок", run["origin_snapshot_id"]) if reassessed
                   else ("Обнаружение", run.get("discovery") or "DNS"),
                   ("Завершён", operation["finished_at"].astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M %Z")
                    if isinstance(operation["finished_at"], datetime) else "—")],
        "metrics": [("Исходных снимков", 1) if reassessed else ("Обнаружено узлов", run["discovered"]),
                    ("Снимков оценено" if reassessed else "Снимков получено", len(inventory)),
                    ("Оценено узлов", sum(node["evaluated"] for node in nodes)),
                    ("Находок по фильтру" if template and template["severities"] else "Находок по узлам",
                     sum(node["findings"] for node in assessed) if assessed else "Нет данных")],
        "coverage": (f"Факты собраны · {run['facts_captured_at']}" if reassessed
                     else f"Адресов проверено · {run['checked']} из {run['scheduled']}"),
        "collection_chart": coverage_chart,
        "window_closed": run.get("window_closed", False), "nodes": nodes, "sections": sections,
        "template_note": report_templates.template_note(template), "findings": findings,
        "severity_labels": report_templates.SEVERITIES,
        "services": services,
        "catalogs": [(key.upper(), row["revision_label"]) for key, row in sorted(run.get("catalogs", {}).items())]
        if "catalogs" in sections else [],
    }


def render(operation, snapshots, format, *, template=None):
    summary = summarize(operation, snapshots, template if format != "xml" else None)
    if format == "html":
        env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape(("html",)))
        return env.get_template("managed_run_export.html").render(**summary, node_html=managed_audit_report.render_html)
    if format == "xml":
        return render_xml(operation["id"], summary)
    return render_pdf(summary)


def render_xml(identifier, summary):
    def clean(value):
        return INVALID_XML.sub("�", str(value))

    root = Element("auditledger_managed_report", version="1", id=str(identifier),
                   demo=str(summary["demo"]).lower(), window_closed=str(summary["window_closed"]).lower())
    SubElement(root, "title").text = clean(summary["title"])
    SubElement(root, "coverage").text = clean(summary["coverage"])
    for key, value in summary["fields"] + summary["metrics"]:
        SubElement(root, "field", name=clean(key)).text = clean(value)
    for source, revision in summary["catalogs"]:
        SubElement(root, "catalog", source=clean(source)).text = clean(revision)
    for row in summary["nodes"]:
        node = SubElement(root, "node", asset=clean(row["asset"]), status=row["status"])
        for field in ("hostname", "os", "collection", "detail", "software", "evaluation", "findings", "link"):
            if row[field] is not None:
                SubElement(node, field).text = clean(row[field])
        if row["findings"] is not None and row["critical"] is not None:
            SubElement(node, "severity", critical=str(row["critical"]), high=str(row["high"]))
        if snapshot := row["snapshot"]:
            document = SubElement(node, "snapshot", id=str(snapshot["id"]), encoding="json")
            for name in ("sha256", "platform", "transport", "identity", "captured_at"):
                if snapshot.get(name) is not None:
                    document.set(name, clean(snapshot[name]))
            document.text = json.dumps(snapshot["report"], ensure_ascii=True, separators=(",", ":"))
    for row in summary["services"]:
        service = SubElement(root, "service", asset=clean(row["asset"]), kind=row["kind"], status=row["status"])
        for field in ("port", "product", "version", "banner"):
            if field in row:
                SubElement(service, field).text = clean(row[field])
        for name, _, value in row["fact_rows"]:
            SubElement(service, "fact", name=clean(name)).text = clean(value)
    indent(root)
    return tostring(root, encoding="utf-8", xml_declaration=True)


class RunDocument(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if marker := getattr(flowable, "run_node", None):
            key, label = marker
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(label, key, closed=True)
        elif marker := getattr(flowable, "audit_section", None):
            key, label = marker
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(label, key, level=1)


def render_pdf(summary):
    stream = BytesIO()
    body = ParagraphStyle("body", fontName=pdf_font(), fontSize=9, leading=13, textColor=report_theme.INK)
    title = ParagraphStyle("title", parent=body, fontSize=20, leading=25, spaceAfter=12, **report_theme.TITLE_STYLE)
    header = ParagraphStyle("header", parent=body, textColor=colors.white)
    section = ParagraphStyle("section", parent=body, fontSize=13, leading=17, spaceBefore=10, spaceAfter=6)
    critical = ParagraphStyle("critical", parent=body, textColor=colors.HexColor("#92283D"))

    def p(value, style=body):
        return Paragraph(escape(str(value)), style)

    def table(labels, rows, widths):
        grid = LongTable([[p(label, header) for label in labels]] + [
            [value if isinstance(value, Paragraph) else p(value) for value in row] for row in rows],
                         colWidths=widths, repeatRows=1, splitInRow=1)
        grid.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), report_theme.GRAPHITE),
            ("LINEBELOW", (0, 0), (-1, 0), 1, report_theme.GOLD),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), (colors.white, report_theme.STRIPE)),
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        return grid

    story = [p(summary["title"], title)]
    if summary["demo"]:
        story.extend([p("Демонстрационный отчёт · используются синтетические данные"), Spacer(1, 8)])
    if summary["template_note"]:
        story.extend([p(summary["template_note"]), Spacer(1, 8)])
    story.append(table([key for key, _ in summary["metrics"]],
                       [[value for _, value in summary["metrics"]]], [129] * 4))
    story.append(Spacer(1, 12))
    story.extend(p(f"{key} · {value}") for key, value in summary["fields"])
    story.append(p(summary["coverage"]))
    total = len(summary["nodes"])
    if total:
        width = A4[0] - 80
        bar = Drawing(width, 13)
        offset = 0
        for _, color, count in summary["collection_chart"]:
            segment = width * count / total
            if count:
                bar.add(Rect(offset, 3, segment, 8, fillColor=colors.HexColor(color), strokeWidth=0))
            offset += segment
        story.extend((p("Покрытие сбора", section), bar,
                      p("  ·  ".join(f"{label} {count}" for label, _, count in summary["collection_chart"]))))
    if summary["window_closed"]:
        story.append(p("Окно обслуживания закрыто. Для оставшихся узлов сбор не начат."))
    story.append(Spacer(1, 12))
    if "nodes" in summary["sections"]:
        story.append(p("Результаты по узлам", section))
        labels = ["Узел", "ОС и сбор", "ПО / оценка", "Находки"]
        rows = []
        for node in summary["nodes"]:
            risk = "Без оценки" if node["findings"] is None else str(node["findings"])
            if node["findings"] is not None and node["critical"] is not None:
                risk += f" · крит. {node['critical']} · выс. {node['high']}"
            software = node["software"] if node["software"] is not None else "—"
            status = " · ".join(filter(None, (node["os"], node["collection"], node["detail"])))
            label = f"{node['hostname']} · {node['asset']}"
            if node["anchor"]:
                label = Paragraph(f'<a href="#{node["anchor"]}" color="{report_theme.LINK_HEX}">'
                                  f'{escape(label)}</a>', body)
            rows.append((label, status, f"{software} · {node['evaluation']}",
                         p(risk, critical if node["critical"] else body)))
        story.append(table(labels, rows, [124, 160, 126, 106]) if rows else p("Узлы в результатах запуска отсутствуют."))
    if "findings" in summary["sections"]:
        story.append(p("Подробные находки", section))
        rows = [(item["asset"], " · ".join(filter(None, (item["identifiers"], item["title"], item["applicability"]))), item["version"],
                 p(summary["severity_labels"].get(item["severity"], "Без уровня"),
                   critical if item["severity"] == "critical" else body)) for item in summary["findings"]]
        story.append(table(["Узел", "Находка", "Версия", "Опасность"], rows, [94, 224, 98, 100]) if rows else
                     p("Среди сохранённых находок нет записей, подходящих под фильтр."))
    story.append(Spacer(1, 10))
    if summary["services"]:
        story.append(p("Метаданные сервисов", section))
        story.append(table(["Адрес и сервис", "Статус", "Метаданные"], [
            (f"{row['asset']} · {row['kind_label']}", row["status_label"],
             " · ".join([str(row[key]) for key in ("port", "product", "version", "banner") if row.get(key)]
                        + [f"{label} · {value}" for _, label, value in row["fact_rows"]]))
            for row in summary["services"]
        ], [124, 110, 282]))
    if summary["catalogs"]:
        story.append(p("Редакции каталогов", section))
        story.extend(p(f"{source} · {revision}") for source, revision in summary["catalogs"])
    for node in summary["nodes"]:
        if snapshot := node["snapshot"]:
            label = f"{node['hostname']} · {node['asset']}"
            heading = p(label, section)
            heading.run_node = (node["anchor"], label)
            story.extend((PageBreak(), heading))
            story.extend(managed_audit_report.pdf_story(snapshot, anchor_prefix=node["anchor"] + "-", include_toc=False))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont(pdf_font(), 8)
        canvas.setFillColor(report_theme.MUTED)
        canvas.drawString(40, 29, "AuditLedger")
        canvas.drawRightString(A4[0] - 40, 29, str(document.page))
        canvas.restoreState()

    RunDocument(stream, pagesize=A4, leftMargin=32, rightMargin=32, topMargin=44, bottomMargin=46,
                title=summary["title"], author="AuditLedger").build(story, onFirstPage=footer, onLaterPages=footer)
    return stream.getvalue()
