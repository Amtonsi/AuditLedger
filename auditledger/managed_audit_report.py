"""Экспорт в PDF неизменяемого снимка управляемой инвентаризации."""

from collections import Counter, defaultdict
from datetime import datetime
from html import unescape
from io import BytesIO
from ntpath import normcase, normpath
import re
import subprocess
import sys
from xml.sax.saxutils import escape, quoteattr

from jinja2 import Environment, PackageLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.platypus import CondPageBreak, LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, TableStyle
from reportlab.platypus.tableofcontents import TableOfContents

from . import managed_inventory, oval_export, report_theme, snapshot_supplement, windows_audit
from .model import canonical
from .oval_export import pdf_font
from .sources.base import json_document


PALETTE = {"critical": ("#831E2F", "#FBE6EA"), "high": ("#8A3516", "#FCEBDD"),
           "medium": ("#664D03", "#FFF4D0"), "low": ("#225271", "#E7F1F8"),
           "info": ("#514C40", "#F2EEE3")}
PORT_STATE = {"reachable": "Доступен с сервера", "refused": "Соединение отклонено",
              "unconfirmed": "Доступ не подтверждён", "unverified": "Локальное наблюдение",
              "local": "Только loopback"}
APPLICATION_STATE = {"matched": "Есть совпадения по версии", "no_match": "По критериям БДУ и CVE совпадений нет",
                     "no_catalog": "Нет записей каталога для идентификации",
                     "unverified": "Недостаточно данных для сопоставления"}
PROCESS_STATE = {**APPLICATION_STATE, "system": "Системный компонент · см. раздел Windows"}
VERSION_SOURCES = {**managed_inventory.WINDOWS_SOURCES, "windows_build": "Сборка Windows"}
RISK_RANK = {level: index for index, level in enumerate(PALETTE)}
OTHER_PLATFORM_GUIDANCE = re.compile(
    r"\b(?:linux|macos|mac os|ubuntu|debian|fedora|suse|redos|рэд ос|ред ос)\b", re.IGNORECASE)


def risk_key(item):
    return RISK_RANK.get(item.get("severity"), len(RISK_RANK)), -(item.get("score") or 0)


class FindingOrder:
    def __init__(self, audit, anchor_prefix=""):
        self.matches = sorted(audit.get("vulnerability_matches", []) + audit.get("bdu_only", []),
                              key=lambda row: (*risk_key(row), row["product"].casefold(), row["version"], row["id"]))
        self.anchors = {id(item): f"{anchor_prefix}finding-{index}" for index, item in enumerate(self.matches, 1)}
        self.ranks = {}
        for item in self.matches:
            for code in (item["id"], *item.get("bdu_ids", [])):
                self.ranks.setdefault(code, risk_key(item))

    def anchor(self, item):
        return self.anchors[id(item)]

    def key(self, *code_lists):
        codes = [code for identifiers in code_lists for code in identifiers]
        unknown_risk = len(RISK_RANK), 0
        return (not codes, *min((self.ranks.get(code, unknown_risk) for code in codes), default=unknown_risk))

    def assignment_key(self, item):
        return self.key(item.get("ids", []), item.get("bdu_ids", []))


def source_url(code):
    return ("https://bdu.fstec.ru/vul/" + code.removeprefix("BDU:") if code.startswith("BDU:")
            else "https://www.cve.org/CVERecord?id=" + code)


def source_codes(item):
    primary = (item.get("primary_bdu") or {}).get("id")
    return tuple(dict.fromkeys(code for code in (primary, item["id"]) if code))


def windows_finding(item):
    return item.get("scope") == "os" or item["product"] == windows_audit.WINDOWS_PRODUCT


def topology_drawing(snapshot, ports, width, font):
    drawing = Drawing(width, 126)
    ink = report_theme.GRAPHITE
    gap, margin = 104, 4
    box = (width - gap) / 2 - margin
    first, second = margin, margin + box + gap
    drawing.add(Line(first + box, 69, second, 69, strokeColor=ink, strokeWidth=1.5))
    drawing.add(Line(second-7, 73, second, 69, strokeColor=ink, strokeWidth=1.5))
    drawing.add(Line(second-7, 65, second, 69, strokeColor=ink, strokeWidth=1.5))
    drawing.add(String(width/2, 80, snapshot["transport"].upper(), fontName=font, fontSize=9,
                       fillColor=ink, textAnchor="middle"))
    for x, label, subtitle in ((first, "Сервер AuditLedger", "Точка проверки"),
                               (second, str(snapshot["asset"]), str(snapshot["hostname"])[:35])):
        drawing.add(Rect(x, 44, box, 51, rx=6, ry=6, fillColor=report_theme.WASH, strokeColor=ink))
        drawing.add(String(x+10, 74, label, fontName=font, fontSize=11, fillColor=ink))
        drawing.add(String(x+10, 55, subtitle, fontName=font, fontSize=8, fillColor=ink))
    reachable = sorted({row["port"] for row in ports if row["protocol"] == "TCP" and row["reachability"] == "reachable"})
    label = ", ".join(map(str, reachable[:20])) if reachable else "нет подтверждённых"
    if len(reachable) > 20:
        label += f" и ещё {len(reachable)-20}"
    drawing.add(String(margin, 23, "TCP с сервера · " + label, fontName=font, fontSize=8.5, fillColor=ink))
    return drawing


class AuditDocument(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if marker := getattr(flowable, "audit_section", None):
            key, label = marker
            self.canv.bookmarkPage(key)
            parent = {"configuration": "Данные проверки", "applications": "Уязвимости и устранение"}.get(key)
            if parent:
                parent_key = key + "-group"
                self.canv.bookmarkPage(parent_key)
                self.canv.addOutlineEntry(parent, parent_key, closed=True)
            self.canv.addOutlineEntry(label, key, level=0 if key == "inventory" else 1)
            self.notify("TOCEntry", (0, label, self.page, key))


def product_risks(matches):
    by_product = defaultdict(list)
    for item in matches:
        by_product[item["product"], item["version"]].append(item)
    for rows in by_product.values():
        rows.sort(key=risk_key)
    return sorted(by_product.items(),
                  key=lambda entry: (risk_key(entry[1][0]), -len(entry[1]), entry[0]))


def source_counts(items):
    return len({code for item in items for code in item.get("bdu_ids", [])}), sum(
        not item["id"].startswith("BDU:") for item in items)


def application_identity(item):
    return (windows_audit.product_key(item["name"]), windows_audit.publisher(item.get("vendor")),
            windows_audit.product_version(item.get("version")))


def inventory_assessment(audit):
    by_identity = {application_identity(item): item for item in audit.get("application_assessment", [])}
    restrictions = defaultdict(dict)
    linked_cves = defaultdict(lambda: defaultdict(set))
    for item in audit.get("vulnerability_matches", []) + audit.get("bdu_only", []):
        if item.get("scope") != "application":
            continue
        identity = application_identity({**item, "name": item["product"]})
        allowed = item.get("range", {}).get("architectures", [])
        codes = {item["id"]: set(allowed)}
        for code in item.get("bdu_ids", []):
            codes[code] = set(item.get("bdu_architectures", {}).get(code, allowed))
            linked_cves[identity][code].update(item.get("referenced_cves", [item["id"]]))
        for code, criterion in codes.items():
            prior = restrictions[identity].get(code, criterion)
            restrictions[identity][code] = prior | criterion if prior and criterion else set()

    def for_row(row):
        identity = application_identity(row)
        entries = row.get("evidence", [])
        if (row.get("kind") == "service" or row.get("kind") == "file" and entries
                and not any(windows_audit.catalog_file_evidence(identity[0], entry) for entry in entries)):
            return {"ids": [], "bdu_ids": [], "status": "unverified"}
        item = by_identity.get(identity, {"ids": [], "bdu_ids": [], "status": "unverified"})
        criteria = restrictions.get(identity, {})
        architectures = windows_audit.application_architectures(row)
        ids = [code for code in item["ids"] if (not criteria.get(code) or criteria[code] & architectures)
               and windows_audit.component_evidence(row, [code]) is not None]
        bdu_ids = [code for code in item.get("bdu_ids", []) if (not criteria.get(code) or criteria[code] & architectures)
                   and windows_audit.component_evidence(row, linked_cves[identity].get(code, ())) is not None]
        if ids == item["ids"] and bdu_ids == item.get("bdu_ids", []):
            return item
        return {**item, "ids": ids, "bdu_ids": bdu_ids, "status": "matched" if ids or bdu_ids else "unverified"}

    return for_row


def _report_section(sections, name):
    entry = sections.get(name)
    if isinstance(entry, dict) and entry.get("status") in ("unavailable", "not_applicable"):
        return {}
    value = windows_audit.section_value(sections, name)
    if name == "password_policy" and not isinstance(value.get("values", {}), dict):
        return {**value, "values": {}}
    return value


def audit_tables(report, order, assessment_for):
    audit = report.get("audit", {})
    entries = []
    for row in report.get("software", []):
        if row.get("kind") == "file" and row.get("evidence"):
            entries.extend({**row, "evidence": [evidence]} for evidence in row["evidence"])
        else:
            entries.append(row)
    software = sorted(entries, key=lambda row: (
        *order.assignment_key(assessment_for(row)), row["name"].casefold(), row["version"], row.get("kind", "")))
    service_products = {row["evidence"][0]["reference"].casefold(): row for row in software
                        if row.get("kind") == "service" and row.get("evidence")}
    services = []
    values = {name: _report_section(audit.get("sections", {}), name)
              for name in ("local_accounts", "system_files", "password_policy", "services")}
    file_findings = defaultdict(list)
    for finding in order.matches:
        for entry in finding.get("version_evidence", []):
            if entry.get("source") == "files" and entry.get("reference"):
                file_findings[normcase(normpath(entry["reference"]))].append(finding)
    control_files = []
    for row in values["system_files"].get("files", []):
        matches = file_findings.get(normcase(normpath(row["path"])), [])
        control_files.append({**row, "findings": matches})
    control_files.sort(key=lambda row: (not row["findings"],
        risk_key(row["findings"][0]) if row["findings"] else (len(RISK_RANK), 0), row["path"].casefold()))
    for row in values["services"].get("entries", []):
        product = service_products.get(row["name"].casefold(), {})
        services.append({**row, "assessment": assessment_for(product) if product else {"ids": [], "bdu_ids": []},
                         "version": product.get("version"), "path_risk": row.get("unquoted_path") and row.get("startup") == "Auto"})
    services.sort(key=lambda row: (order.assignment_key(row["assessment"]), not row["path_risk"], row["name"].casefold()))
    accounts = sorted(values["local_accounts"].get("accounts", []), key=lambda item: (
        not (item.get("enabled") and (item.get("builtin_rid") == 501 or
             (item.get("admin_group") and item.get("password_required") is False))), item["name"].casefold()))
    processes = []
    for row in audit.get("process_assessment", []):
        assessment = assessment_for({"name": row.get("product"), "vendor": row.get("vendor"),
                                     "version": row.get("version"), "kind": "file", "evidence": [
                                         {"source": "files", "reference": row.get("path") or "",
                                          "architecture": row.get("architecture")}]})
        bdu_ids = sorted(set(row.get("bdu_ids", [])) | set(assessment.get("bdu_ids", [])))
        processes.append({**row, "bdu_ids": bdu_ids})
    processes.sort(key=lambda row: (order.key(row["cve_ids"], row["bdu_ids"]), row["pid"]))
    return {"values": values, "accounts": accounts, "services": services, "software": software,
            "files": [row for row in software if row.get("kind") == "file"],
            "control_files": control_files,
            "applications": sorted(audit.get("application_assessment", []), key=lambda row: (
                order.assignment_key(row), row["name"].casefold(), row["version"])),
            "processes": processes,
            "ports": sorted(audit.get("ports", []), key=lambda row: (
                risk_key(row), row["reachability"] != "reachable", row["protocol"], row["port"])),
            "findings": sorted(audit.get("findings", []), key=risk_key)}


def assignment_label(item):
    if applicability := item.get("applicability"):
        label = windows_audit.APPLICABILITY_LABELS.get(applicability["status"], applicability["status"])
        return f"{label}. {applicability['reason']}"
    details = item.get("assignment", {})
    basis = details.get("basis")
    if basis not in windows_audit.ASSIGNMENT_BASIS:
        return "Доказательность в снимке не указана."
    label = windows_audit.ASSIGNMENT_BASIS[basis]
    if details.get("conditional"):
        return f"Совпадение версий. Дополнительные условия поставщика требуют проверки. {label}."
    if basis == "observed_file":
        return f"Предварительное совпадение. {label}, регистрация пакета не подтверждена."
    return f"Подтверждён диапазон версий. {label}."


def process_labels(row):
    bdu = row.get("bdu_ids", [])
    if not row["cve_ids"] and not bdu:
        return PROCESS_STATE[row["catalog_status"]]
    components = row.get("component_cve_ids", [])
    product = sorted(set(row["cve_ids"]) - set(components))
    parts = ["БДУ · " + ", ".join(bdu)] if bdu else []
    if components:
        parts.append("Компонент · " + ", ".join(components))
    if product:
        parts.append("Продукт · " + ", ".join(product))
    return " / ".join(parts)


def affected_range_labels(bound):
    labels = []
    for variant in bound.get("variants", [bound]):
        if variant.get("raw"):
            text = variant["raw"]
        elif variant.get("exact"):
            text = "точная версия " + variant["from"]
        else:
            relation = "≤" if variant["inclusive"] else "<"
            text = f'{variant["from"]} ≤ версия {relation} {variant["until"]}'
        if architectures := variant.get("architectures"):
            text += " (" + ", ".join(architectures) + ")"
        labels.append(text)
    return labels


def version_evidence_labels(item):
    for record in item.get("version_evidence", []):
        source = VERSION_SOURCES.get(record["source"], record["source"])
        stamp = record.get("observed_at")
        if stamp and record.get("previous_pass"):
            stamp = "Предыдущий проход " + stamp
        yield " · ".join(filter(None, (source, record.get("version"), record.get("architecture"),
                                       record.get("reference"), stamp)))


def review_criteria(item):
    for criterion in item.get("criteria", []):
        if item["source"] == "bdu":
            yield " · ".join(filter(None, (criterion.get("version"), criterion.get("platform"))))
        else:
            yield " · ".join(affected_range_labels(criterion))


def card_heading(item):
    primary = item.get("primary_bdu", {})
    identifiers = [primary.get("id"), item["id"]] if primary else [item["id"]]
    return " · ".join(filter(None, identifiers))


def report_remediation(item):
    primary = item.get("primary_bdu") or {}
    for text in (primary.get("solution"), item.get("remediation"), item.get("solution")):
        if text and not OTHER_PLATFORM_GUIDANCE.search(clean := unescape(text)):
            return clean
    if item["id"].startswith("BDU:"):
        return "Сверьте меры для Windows и обнаруженной версии ПО по карточке БДУ."
    return windows_audit.remediation({**item, "solution": ""})


def linux_report_context(snapshot):
    result = snapshot["report"]["linux_oval"]
    context = oval_export.report_context({
        "id": snapshot["id"], "asset": snapshot["asset"], "platform": "linux",
        "source_name": "Управляемая инвентаризация",
        "created_at": (snapshot["captured_at"] if isinstance(snapshot["captured_at"], datetime)
                       else datetime.fromisoformat(snapshot["captured_at"])), "input_sha256": result["results_sha256"],
        "report": result,
    })
    context["packages"] = snapshot["report"]["software"]
    return context


def render_html(snapshot):
    report = snapshot["report"]
    env = Environment(loader=PackageLoader("auditledger"), autoescape=select_autoescape(("html",)))
    if report.get("linux_oval"):
        return env.get_template("node_report_export.html").render(**linux_report_context(snapshot))
    audit = report.get("audit", {})
    order = FindingOrder(audit)
    matches = order.matches
    chart = Counter(item["severity"] for item in matches)
    groups = product_risks(matches)
    assessment_for = inventory_assessment(audit)
    tables = audit_tables(report, order, assessment_for)
    coverage = (snapshot_supplement.coverage_rows(report, snapshot.get("transport", "offline"))
                if audit.get("sections") else [])
    return env.get_template("managed_audit_export.html").render(
        snapshot=snapshot, report=report, audit=audit, groups=groups, chart=chart,
        chart_max=max(chart.values(), default=1), matches=matches, severity=windows_audit.SEVERITY,
        application_state=APPLICATION_STATE, process_state=PROCESS_STATE,
        **tables, port_state=PORT_STATE, assessment_for=assessment_for, windows_items=filter(windows_finding, matches),
        coverage_labels=managed_inventory.SOFTWARE_COVERAGE_LABELS,
        file_collection_states=windows_audit.FILE_COLLECTION_STATES,
        password_fields=windows_audit.PASSWORD_FIELDS,
        audit_coverage_rows=coverage,
        anchor=order.anchor, source_codes=source_codes, source_url=source_url,
        assignment_label=assignment_label, process_labels=process_labels, card_heading=card_heading,
        report_remediation=report_remediation,
        source_counts=source_counts, version_evidence_labels=version_evidence_labels,
        affected_range_labels=affected_range_labels,
        applicability_labels=windows_audit.APPLICABILITY_LABELS, review_criteria=review_criteria,
    )


def severity_chart(matches, width, font):
    counts = Counter(item["severity"] for item in matches)
    drawing = Drawing(width, 103)
    maximum = max(counts.values(), default=1)
    span = width - 178
    for index, level in enumerate(PALETTE):
        y = 88 - index * 18
        count = counts[level]
        fore, pale = map(colors.HexColor, PALETTE[level])
        drawing.add(String(0, y, windows_audit.SEVERITY[level], fontName=font, fontSize=8.5, fillColor=fore))
        drawing.add(Rect(102, y-2, span, 8, fillColor=pale, strokeColor=None))
        if count:
            drawing.add(Rect(102, y-2, span * count / maximum, 8, fillColor=fore, strokeColor=None))
        drawing.add(String(width-5, y, str(count), textAnchor="end", fontName=font, fontSize=8.5, fillColor=fore))
    return drawing


def render_in_worker(snapshot):
    result = subprocess.run(
        [sys.executable, "-m", "auditledger.managed_audit_report"], input=canonical(snapshot),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=180, check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if not result.stdout.startswith(b"%PDF-"):
        raise OSError("Invalid PDF response")
    return result.stdout


def pdf_story(snapshot, *, anchor_prefix="", include_toc=True):
    report = snapshot["report"]
    if report.get("linux_oval"):
        return oval_export.pdf_story(linux_report_context(snapshot))
    audit = report.get("audit", {})
    sections = audit.get("sections", {})
    value = lambda name: _report_section(sections, name)
    build = value("build")
    cve_matches = audit.get("vulnerability_matches", [])
    catalog_status = audit.get("catalog_status")
    catalog_notice = ""
    if catalog_status == "unavailable":
        catalog_notice = "Для этого снимка редакция CVE недоступна."
    elif catalog_status != "evaluated":
        catalog_notice = "Оценка по каталогу CVE не подтверждена."
    order = FindingOrder(audit, anchor_prefix)
    matches = order.matches
    assessment_for = inventory_assessment(audit)
    tables = audit_tables(report, order, assessment_for)
    findings, ports = tables["findings"], tables["ports"]
    common = ParagraphStyle("body", fontName=pdf_font(), fontSize=9, leading=12, textColor=report_theme.INK)
    title = ParagraphStyle("title", parent=common, fontSize=24, leading=29, spaceAfter=12, **report_theme.TITLE_STYLE)
    heading = ParagraphStyle("heading", parent=common, fontSize=15, leading=20, spaceBefore=10, spaceAfter=8)
    subheading = ParagraphStyle("subheading", parent=common, fontSize=11, leading=15, spaceBefore=8, spaceAfter=5)
    note = ParagraphStyle("note", parent=common, fontSize=8.2, leading=11, spaceAfter=7)
    cell = ParagraphStyle("cell", parent=common, fontSize=8.2, leading=10.7)
    grid_cell = ParagraphStyle("grid", parent=cell, fontSize=7.5, leading=10)
    detail = ParagraphStyle("detail", parent=cell, spaceAfter=4)
    head = ParagraphStyle("head", parent=cell, textColor=colors.white)
    toc_style = ParagraphStyle("toc", parent=common, leftIndent=14, leading=21)
    accent = report_theme.GRAPHITE
    width = A4[0] - 84
    content = []

    def text(data, style=common):
        return Paragraph(escape(str(data if data is not None and data != "" else "—")), style)

    def risk(level):
        fore, back = PALETTE.get(level, PALETTE["info"])
        return Paragraph(f'<font color="{fore}" backColor="{back}">'
                         f'{windows_audit.SEVERITY.get(level, "Информация")}</font>', cell)

    def table(labels, rows, widths, *, compact=False):
        if not rows:
            content.append(text("Нет записей для отображения.", note))
            return
        values = [[text(label, head) for label in labels]]
        values += [[item if isinstance(item, Paragraph) else text(item, cell) for item in row] for row in rows]
        tab = LongTable(values, colWidths=[width * factor / sum(widths) for factor in widths], repeatRows=1, splitInRow=1,
                        hAlign="LEFT")
        pad = 2 if compact else 4
        tab.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), accent),
            ("LINEBELOW", (0, 0), (-1, 0), 1, report_theme.GOLD),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), (colors.white, report_theme.STRIPE)),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), pad), ("BOTTOMPADDING", (0, 0), (-1, -1), pad),
        ]))
        content.extend((tab, Spacer(1, 9)))

    def section(key, label):
        content.append(PageBreak())
        flow = text(label, heading)
        flow.audit_section = (anchor_prefix + key, label)
        content.append(flow)

    def sub(label):
        content.extend((CondPageBreak(64), text(label, subheading)))

    def cve_cell(item, grid=False):
        color, background = PALETTE.get(item["severity"], PALETTE["info"])
        score = f' · {item["score"]:.1f}' if item["score"] else ""
        external = ' · '.join(f'<a href={quoteattr(source_url(code))} color="{report_theme.LINK_HEX}">'
                              f'{"БДУ" if code.startswith("BDU:") else "CVE"}</a>' for code in source_codes(item))
        return Paragraph(f'<a href="#{order.anchor(item)}" color="{color}">{escape(item["id"])}</a>'
                         f'<font color="{color}" backColor="{background}">{score}</font><br/>{external}',
                         grid_cell if grid else cell)

    def ids_for(row):
        return ", ".join((*row.get("bdu_ids", []), *row.get("ids", [])))

    def brief(message):
        content.append(text(message, note))

    def num(count):
        return f"{count:,}".replace(",", " ")

    content.append(text("Аудит защищённости узла", title))
    working = f"{build['build']}.{build['revision']}" if "build" in build and "revision" in build else ""
    if matches:
        sub("ПО с наивысшим риском")
        table(["Продукт", "Версия", "Макс. риск", "БДУ", "CVE"], [
            (text(product, ParagraphStyle("critical_product", parent=cell,
                  textColor=colors.HexColor(PALETTE["critical"][0]), backColor=colors.HexColor(PALETTE["critical"][1])))
             if items[0]["severity"] == "critical" else product,
             version, risk(items[0]["severity"]), *map(num, source_counts(items)))
            for (product, version), items in product_risks(matches)[:5]
        ], (195, 105, 105, 52, 52), compact=True)
        sub("Распределение находок по риску")
        content.append(severity_chart(matches, width, pdf_font()))
    provenance = []
    if reassessment := report.get("reassessment"):
        provenance = [("Исходный снимок", reassessment["origin_snapshot_id"]),
                      ("Пересчёт сохранён", snapshot.get("captured_at"))]
    if signature := report.get("input_signature"):
        provenance.extend([("Издатель снимка", signature["name"]), ("Время подписи", signature["signed_at"]),
                           ("SHA-256 входного файла", signature["sha256"])])
        if signature.get("encoding") == "gzip":
            provenance.append(("Сжатый снимок gzip", f"{num(signature['file_bytes'])} байт при передаче / "
                                                      f"{num(signature['payload_bytes'])} байт после распаковки"))
    identity = report.get("node_identity", {})
    provenance.extend((label, identity[key]) for key, label in (("dns_name", "Имя DNS"), ("netbios_name", "NetBIOS"))
                      if identity.get(key))
    offline = snapshot["transport"] == "offline"
    table(["Параметр", "Значение"], [
        ("Узел", snapshot["hostname"]), ("Адрес", snapshot["asset"]), ("ОС", report.get("os")),
        ("Рабочая сборка", working or report.get("release")),
        ("Факты собраны" if report.get("facts_captured_at") or not offline else "Снимок принят",
         report.get("facts_captured_at") or snapshot.get("captured_at")),
        *provenance,
        ("Доступ", "Подписанный снимок из папки" if offline else f"{snapshot['transport'].upper()} · {snapshot['identity']}"),
        ("CVE по диапазонам версий", num(len(cve_matches)) if cve_matches or not catalog_notice else catalog_notice),
        ("БДУ без присвоенной CVE", num(len(audit.get("bdu_only", [])))),
    ], (123, 380))
    brief("Результаты CVE показывают совпадение диапазонов поставщика. Проверяемая функция может зависеть от конфигурации узла. Цвет обозначает уровень, который также подписан текстом.")
    legend = [[risk(level) for level in PALETTE]]
    table(["Критический риск", "Высокий риск", "Средний риск", "Низкий риск", "Сведения"], legend, (1, 1, 1, 1, 1))
    inventory_states = Counter(assessment_for(row)["status"] for row in report.get("software", []))
    if inventory_states:
        brief(f"Проверка строк инвентаризации · {num(inventory_states.total())}. "
              f"С присвоениями БДУ или CVE · {num(inventory_states['matched'])}. "
              f"Критерии не совпали · {num(inventory_states['no_match'])}. "
              f"Без записи о продукте · {num(inventory_states['no_catalog'])}. "
              f"Недостаточно данных · {num(inventory_states['unverified'])}.")
    counts = Counter(item["severity"] for item in matches)
    high_ports = sorted({item["port"] for item in ports if item["severity"] == "high" and item["reachability"] == "reachable"})
    if high_ports:
        brief("Доступные с сервера порты с высоким риском · " + ", ".join(map(str, high_ports)) + ".")
    if counts:
        brief("Находки по уровням · " + ", ".join(f"{windows_audit.SEVERITY[level]} {num(counts[level])}"
                                            for level in PALETTE if counts[level]) + ".")
        measured = Counter(item.get("assignment", {}).get("basis") for item in matches)
        if any(measured.get(basis) for basis in windows_audit.ASSIGNMENT_BASIS):
            brief("Доказательность присвоения · " + " · ".join(
                f"{label.lower()} {num(measured[basis])}" for basis, label in windows_audit.ASSIGNMENT_BASIS.items()
                if measured[basis]) + ".")
    if dispositions := audit.get("applicability_counts"):
        brief("Применимость по сохранённым фактам · " + " · ".join(
            f"{label.lower()} {num(dispositions[status])}" for status, label in windows_audit.APPLICABILITY_LABELS.items()
            if dispositions.get(status)) + ".")
    if cpe := report.get("linux_cpe"):
        sub("Сопоставление Linux по CPE")
        source = f"NVD CVE · {cpe['revision']}" if cpe.get("revision") else "Каталог NVD недоступен"
        brief(cpe["cpe"] + " · " + source)
        if cpe["status"] == "evaluated":
            for candidate in cpe["findings"]:
                url = "https://nvd.nist.gov/vuln/detail/" + candidate["id"]
                content.append(Paragraph(f'<a href={quoteattr(url)} color="{report_theme.LINK_HEX}">{escape(candidate["id"])}</a>'
                                         f' · Вероятно · {escape(candidate["reason"])}', detail))
            if not cpe["findings"]:
                brief("В проверенной редакции точных совпадений CPE нет.")
    if include_toc:
        content.append(PageBreak())
        sub("Содержание")
        toc = TableOfContents()
        toc.levelStyles = [toc_style]
        content.append(toc)

    section("configuration", "1. Конфигурация и парольная политика")
    table(["Риск", "Наблюдение", "Доказательство"], [
        (risk(item["severity"]), item["title"],
         item["evidence"] + (" Устранение · " + item["remediation"] if item.get("remediation") else ""))
        for item in findings
    ], (100, 179, 226))
    supplement = report.get("collection", {}).get("supplement", {})
    if supplement.get("adopted"):
        brief("Недостающие разделы дополнены подписанным снимком от " + supplement["captured_at"] + ".")
    if sections:
        sub("Покрытие аудита по источникам")
        table(["Раздел", "Источники и статусы", "Результат"], [
            (row["label"], " / ".join(row["observations"]),
             " · ".join(filter(None, (row["status"], "из снимка" if row["adopted"] else "", row["note"]))))
            for row in snapshot_supplement.coverage_rows(report, snapshot.get("transport", "offline"))
        ], (147, 212, 150), compact=True)
    policy = value("password_policy")
    sub("Результирующая политика безопасности")
    if policy:
        brief(f"Источник · {policy.get('source', '—')}. Член домена · " +
              {True: "да.", False: "нет."}.get(policy.get("domain_joined"), "нет сведений."))
        policy_values = policy.get("values", {})
        if policy.get("missing"):
            brief("Параметры без доступных данных · " + ", ".join(policy["missing"]) + ".")
        table(["Параметр", "Фактическое значение"], [
            (label, policy_values.get(name)) for name, label in windows_audit.PASSWORD_FIELDS.items()
        ], (352, 157))
        if policy_values.get("LockoutBadCount") == 0:
            brief("Блокировка отключена. Длительность блокировки и окно сброса не действуют при нулевом пороге.")
    servicing = value("servicing")
    sub("Обновления и защита")
    configuration = [
        ("Рабочая версия ядра", build.get("kernel")), ("Последняя загрузка", build.get("boot")),
        ("Ожидается перезагрузка CBS", servicing.get("reboot_pending")),
        ("Активных записей лицензии ESU в проверенной выборке", servicing.get("esu_licensed")),
        ("Записи Get-HotFix", ", ".join(report.get("updates", []))),
        ("Подпись SMB, сервер / клиент", f"{value('smb').get('server_sign')} / {value('smb').get('client_sign')}"),
        ("Небезопасный гостевой вход SMB", value("smb").get("guest")),
        ("Защита Defender в реальном времени", value("defender").get("realtime")),
        ("UAC / защищённый рабочий стол", f"{value('uac').get('enabled')} / {value('uac').get('secure_desktop')}"),
        ("RDP, включён / NLA", f"{value('remote_desktop').get('enabled')} / {value('remote_desktop').get('nla')}"),
        ("Secure Boot", value("secure_boot").get("enabled")),
    ]
    configuration.extend((f"Брандмауэр {p['name']}", f"{p.get('enabled')} / {p.get('inbound', '—')}")
                         for p in value("firewall").get("profiles", []))
    configuration.extend((f"BitLocker {v['volume']}", f"{v['protection']} / {v['state']}")
                         for v in value("disk_protection").get("volumes", []))
    table(["Параметр", "Значение"], configuration, (228, 281))
    table(["Пакет обслуживания CBS", "Тип", "Статус"], [
        (item["name"], item["type"], item["state"]) for item in servicing.get("packages", [])
    ], (350, 81, 78), compact=True)
    hardware = value("hardware")
    if hardware:
        sub("Оборудование и адреса")
        table(["Объект", "Наблюдение"], [
            ("Модель", f"{hardware.get('manufacturer')} / {hardware.get('model')}"),
            ("BIOS", hardware.get("bios")), ("Оперативная память",
                f"{memory/1024**3:.1f} ГиБ" if isinstance(memory := hardware.get("memory"), (int, float)) else "—"),
            *[("Процессор", f"{item['name']} / ядер {item.get('cores', '—')} / потоков {item.get('threads', '—')}")
              for item in hardware.get("processors", [])],
            *[("Диск", f"{item['model']} / {item['size']/1024**3:.1f} ГиБ") for item in hardware.get("disks", [])],
            *[("Адаптер", f"{item['description']} / {', '.join(item['addresses'])}")
              for item in hardware.get("interfaces", [])],
        ], (130, 379))

    section("accounts", "2. Локальные учётные записи и группы")
    local = value("local_accounts")
    accounts = tables["accounts"]
    def flag(value):
        return "Да" if value is True else "Нет" if value is False else "—"
    brief("Состояние локальных учётных записей, профиль, параметры пароля, прямое членство в группах и назначения прав из политики. Права через группу показаны по известному прямому членству.")
    if local.get("missing"):
        brief("Ограничения сбора · " + ", ".join(local["missing"]) + ".")
    table(["Учётная запись", "Включена", "Заблокирована", "В группе администраторов", "SID"], [
        (item["name"], flag(item.get("enabled")), flag(item.get("locked")), flag(item.get("admin_group")), item["sid"])
        for item in accounts
    ], (120, 63, 81, 100, 145))
    for item in accounts:
        sub(item["name"])
        table(["Параметр", "Значение"], [
            ("Полное имя / описание", " · ".join(filter(None, (item.get("full_name"), item.get("description"))))),
            ("Источник / тип / состояние", f'{item.get("source") or "—"} / {item.get("account_type") or "—"} / {item.get("status") or "—"}'),
            ("Встроенная роль RID", item.get("builtin_rid")),
            ("Пароль обязателен по флагу", flag(item.get("password_required"))),
            ("Пароль может менять пользователь", flag(item.get("password_changeable"))),
            ("Действует срок пароля", flag(item.get("password_expires_flag"))),
            ("Последняя установка пароля", item.get("password_last_set")),
            ("Дата истечения пароля", item.get("password_expires")),
            ("Дата окончания учётной записи", item.get("account_expires")),
            ("Последний вход", item.get("last_logon")),
            ("Профиль существует / загружен", f'{flag(item.get("has_profile"))} / {flag(item.get("profile_loaded"))}'),
            ("Прямое членство", ", ".join(group["name"] for group in item.get("member_groups", []))),
            ("Прямые назначения прав", ", ".join(item.get("direct_rights", []))),
            ("Назначения через группы", ", ".join(item.get("group_rights", []))),
        ], (184, 325), compact=True)
    if local.get("groups"):
        sub("Локальные группы")
        table(["Группа", "SID", "Участники", "Статус"], [
            (group["name"], group["sid"], group.get("members"), "Собрано" if group["status"] == "collected" else "Недоступно")
            for group in local["groups"]
        ], (218, 144, 64, 83))

    section("network", "3. Открытые порты и службы")
    brief("TCP: проверяется только соединение с сервера аудита к наблюдаемому адресу и порту. UDP: перечислены сокеты на узле. Уровень порта отражает условия доступа и настройки, а не оценку CVSS.")
    table(["Сокет", "Процесс / службы", "Доступ с сервера", "Риск", "Обоснование"], [
        (f"{p['protocol']} {p['port']}\n{p['ip']}", " · ".join(
            item for item in [p.get("process"), p.get("service"), ", ".join(p.get("services", []))] if item),
         PORT_STATE[p["reachability"]], risk(p["severity"]), p["explanation"])
        for p in ports
    ], (89, 106, 98, 78, 138))
    sub("Установленные службы Windows")
    table(["Имя и состояние", "Запуск / учётная запись", "Бинарный файл и версия", "Находки"], [
        (f"{item['name']} / {item.get('state') or 'Нет данных'}",
         f"{item.get('startup') or 'Нет данных'} / {item.get('identity') or '—'}",
         " · ".join(filter(None, (item.get("binary"), item.get("version")))),
         " · ".join(filter(None, (ids_for(item["assessment"]),
                                   "Путь запуска требует проверки" if item["path_risk"] else ""))))
        for item in tables["services"]
    ], (120, 103, 162, 124), compact=True)

    section("filesystem", "4. Контроль файлов на узле")
    file_scope = report.get("software_coverage", {}).get("files", {})
    if file_scope.get("all_local_disks"):
        status = managed_inventory.SOFTWARE_COVERAGE_LABELS.get(file_scope.get("status"), "—")
        brief(f"Обход фиксированных дисков · {', '.join(file_scope.get('roots', [])) or '—'} · {status}. "
              f"Файлов {num(file_scope.get('files_seen', 0))}, каталогов {num(file_scope.get('directories_seen', 0))}, "
              f"ошибок чтения {num(file_scope.get('errors', 0))}.")
        if file_scope.get("access_denied"):
            brief(f"Windows отказала в доступе при {num(file_scope['access_denied'])} операциях чтения.")
        if file_scope.get("passes"):
            brief(f"Проходов {num(file_scope['passes'])} · факты собраны с {file_scope['started_at']} "
                  f"по {file_scope['observed_at']}.")
        if file_scope.get("continuation_pending"):
            brief(f"Последняя точка обхода {file_scope['continuation_directory']}.")
    elif file_scope.get("scope") == "wmi_directories":
        brief("Метаданные отдельных системных каталогов WMI.")
        for directory in file_scope.get("directories", []):
            status = windows_audit.SECTION_STATUS.get(directory["status"], "Пропущен")
            brief(f"{directory['path']} · {status} · записей {num(directory['records'])}.")
    elif file_scope.get("roots") and file_scope.get("scope") == "drive_roots":
        brief("Проверены только корни дисков · " + ", ".join(file_scope["roots"]) + ".")
    elif file_scope.get("roots"):
        brief("Область файлового сбора · " + ", ".join(file_scope["roots"]) + ".")
    else:
        brief("В снимке отсутствует подтверждение обхода фиксированных дисков.")
    if smb := report.get("smb_file_search"):
        sub("Поиск файлов через SMB")
        brief(managed_inventory.LABELS.get(smb["status"], "Недоступно"))
        table(["Общий ресурс", "Каталог", "Получено путей", "Статус"], [
            (folder["share"], folder["path"] or "Корень", num(len(folder["files"])),
             managed_inventory.LABELS.get(folder["status"], "Пропущено"))
            for folder in smb["folders"]
        ], (125, 185, 92, 106), compact=True)
    sub("Уязвимости по найденным файлам")
    table(["Продукт", "Версия", "Путь обнаружения", "БДУ / CVE"], [
        (row["name"], row["version"], evidence["reference"], codes)
        for row in tables["files"] if (codes := ids_for(assessment_for(row)))
        for evidence in row.get("evidence", [])
    ], (105, 76, 182, 146), compact=True)
    content.append(Paragraph('Все позиции файлового сбора включены в '
                             f'<a href="#{anchor_prefix}inventory" color="{report_theme.LINK_HEX}">раздел 9</a>.', note))
    sub("Контроль системных каталогов")
    system = value("system_files")
    sampled = system.get("scope") == "system_sample"
    if sampled:
        origin = "Источник WMI. " if system.get("source") == "WMI:CIM_DataFile" else ""
        brief(origin + "Статус сбора указан для каждого файла из контрольной выборки.")
    else:
        brief("В таблице приведены полученные метаданные системных файлов. Разрешающая запись ACL требует оценки эффективных прав.")
    table(["Каталог", "Статус", "Файлов / бинарных", "Владелец / широкая запись"], [
        (item["path"], {"collected": "Собрано", "absent": "Отсутствует", "skipped": "Пропущено",
                       "unavailable": "Недоступно"}.get(item["status"], item["status"]),
         f'{item.get("files", "—")} / {item.get("binaries", "—")}',
         (item.get("owner", "") + (" · " + ", ".join(item["broad_write"]) if item.get("broad_write") else "")))
        for item in sorted(system.get("folders", []), key=lambda row: (
            not (row.get("broad_write") and not row["path"].lower().endswith("\\temp")), row["path"].casefold()))
    ], (177, 71, 82, 179))
    table(["Контрольный файл", "Версия и подпись", "Размер, дата и SHA-256", "БДУ / CVE"], [
        (item["path"], " / ".join(filter(None, (
            item.get("version") or "—", item.get("signature"),
            windows_audit.FILE_COLLECTION_STATES.get(item.get("status"))))),
         f"{item.get('size', '—')} байт · {item.get('modified', '—')} · {item.get('sha256', '—')}",
         ", ".join(dict.fromkeys(code for match in item["findings"] for code in source_codes(match))))
        for item in tables["control_files"]
    ], (137, 105, 170, 97))

    section("topology", "5. Топология сети")
    topology = audit.get("topology", {})
    if topology:
        brief(f"Диапазон {topology['scope']} · обнаружение {topology['method']} · узлов {topology['discovered']}.")
    if offline:
        brief("Снимок загружен из папки. Сетевые связи и доступность портов с сервера в этом запуске не проверялись.")
    else:
        content.append(topology_drawing(snapshot, ports, width, pdf_font()))
    brief("Линия отражает подтверждённый сеанс аудита. Коммутаторы, маршрутизаторы и транзитные связи не измерялись.")
    if topology.get("hosts"):
        table(["Найденный адрес", "Имя узла", "Наблюдение"], [
            (host["address"], host["hostname"],
             "Сеанс аудита подтверждён" if host["address"] == snapshot["asset"] else "Обнаружен в диапазоне")
            for host in sorted(topology["hosts"], key=lambda row: row["address"] != snapshot["asset"])
        ], (134, 224, 151))
        if topology["discovered"] > len(topology["hosts"]):
            brief(f"В отчёте показаны первые {len(topology['hosts'])} обнаруженных узлов.")

    section("processes", "6. Процессы и привязки CVE")
    processes = tables["processes"]
    if processes:
        brief("Связь устанавливается по продукту, издателю и версии исполняемого файла. "
              "Для системных процессов CVE уровня сборки вынесены в раздел Windows.")
        table(["PID / родитель", "Процесс и файл", "Продукт / версия", "Применимость"], [
            (f"{row['pid']} / {row['parent']}", " · ".join(filter(None, (row["name"], row.get("path")))),
             " · ".join(filter(None, (row.get("product"), row.get("version")))),
             process_labels(row))
            for row in processes
        ], (64, 179, 104, 162), compact=True)
        total = value("processes").get("total", len(processes))
        if total > len(processes):
            brief(f"Прочитано {len(processes)} из {total} процессов.")
    else:
        brief("Список запущенных процессов недоступен в этом снимке.")

    section("applications", "7. Уязвимости приложений и компонентов")
    brief("Подтверждённое по версии совпадение требует идентифицированного установленного продукта "
          "или проверенного системного файла, подходящей версии и применимой платформы.")
    brief("Косвенное совпадение включается как предварительное, если у найденного файла определены продукт, "
          "издатель и версия, попадающая в диапазон поставщика. Условия конфигурации требуют отдельной проверки.")
    assessed = tables["applications"]
    if assessed:
        brief("Статус CVE относится к проверенной редакции каталога и поддерживаемым выражениям версий. Находки БДУ указаны в отдельной колонке.")
        table(["Приложение / издатель", "Версия", "БДУ", "CVE / статус"], [
            (f"{row['name']} · {row['vendor']}", row["version"],
             ", ".join(row.get("bdu_ids", [])) or "—",
             ", ".join(row["ids"]) or APPLICATION_STATE[row["status"]])
            for row in assessed
        ], (182, 75, 132, 120), compact=True)

    def cve_detail(item):
        bound = item["range"]
        primary = item.get("primary_bdu", {})
        fore, _ = PALETTE.get(item["severity"], PALETTE["info"])
        content.append(CondPageBreak(65))
        content.append(Paragraph(f'<a name="{order.anchor(item)}"/><font color="{fore}">{escape(card_heading(item))}</font> · '
                                 + escape(primary.get("title") or item.get("title") or item["product"]), subheading))
        description = (primary.get("description") or item.get("description") or item.get("title")
                       or "Описание недоступно в сохранённой редакции.")
        content.append(text(description, detail))
        range_text = " · ".join(affected_range_labels(bound))
        score = f' · CVSS {item["score"]:g}' if item["score"] else " · CVSS отсутствует"
        catalog = "БДУ" if item["id"].startswith("BDU:") else "CVE"
        content.append(text(f"{item['product']} {item['version']} · Диапазон {catalog} · {range_text} · "
                            + windows_audit.SEVERITY[item["severity"]] + score, detail))
        if evidence := item.get("evidence"):
            content.append(text("Основание · " + evidence, detail))
        if item.get("assignment"):
            content.append(text("Точность присвоения · " + assignment_label(item), detail))
        for source in version_evidence_labels(item):
            content.append(text("Источник версии · " + source, detail))
        if primary:
            basis = item.get("bdu_basis", {}).get(primary.get("id"))
            explanation = ("Критерии БДУ совпали. CVE проверена дополнительно." if basis == "direct" else
                           "Продукт и платформа совпали, диапазон версии подтверждён по CVE.")
            content.append(text("Первичный источник · БДУ. " + explanation, detail))
            criteria = [label + " " + primary[key] for label, key in
                        (("версия", "version_criterion"), ("платформа", "platform_criterion")) if primary.get(key)]
            if any(criteria):
                content.append(text("Критерии БДУ · " + " · ".join(criteria), detail))
        elif item.get("bdu_rejected"):
            content.append(text("Источник · CVE. У связанной карточки БДУ не подтверждены критерии для этого продукта и платформы.", detail))
        content.append(text("Устранение · " + report_remediation(item), detail))
        if workaround := item.get("workaround"):
            content.append(text("Временная мера поставщика · " + workaround, detail))
        links = []
        for identifier in item.get("bdu_ids", []):
            links.append((f"https://bdu.fstec.ru/vul/{identifier.removeprefix('BDU:')}", identifier))
        if not item["id"].startswith("BDU:"):
            links.append((f"https://www.cve.org/CVERecord?id={item['id']}", "Карточка CVE"))
        elif item.get("referenced_cves"):
            content.append(text("Ссылки из карточки БДУ без присвоения · " + ", ".join(item["referenced_cves"]), detail))
        links.extend((url, f"Бюллетень поставщика {index}") for index, url in enumerate(item.get("advisories", [])[:4], 1))
        content.append(Paragraph("  ·  ".join(f'<a href={quoteattr(url)} color="{report_theme.LINK_HEX}">{escape(label)}</a>'
                                              for url, label in links), detail))

    app_matches = [item for item in matches if not windows_finding(item)]
    if not app_matches and not catalog_notice:
        brief("В этом снимке нет совпадений CVE по версиям приложений.")
    elif catalog_notice:
        brief(catalog_notice)
    for item in app_matches:
        cve_detail(item)
    if exclusions := audit.get("platform_exclusions"):
        sub("Исключено после проверки платформы")
        table(["Идентификатор", "Решение"], [(item["id"], item["reason"]) for item in exclusions], (136, 373))

    section("vulnerabilities", "8. Все выявленные уязвимости Windows")
    sources = audit.get("catalogs", {})
    system_matches = [item for item in matches if windows_finding(item)]
    if system_matches:
        brief("Уязвимости отсортированы по риску и CVSS. Идентификатор открывает подробную карточку в этом PDF. "
              "Ссылки БДУ и CVE ведут к источникам.")
        rows = [[cve_cell(item, grid=True) for item in system_matches[pos:pos+5]]
                for pos in range(0, len(system_matches), 5)]
        table(["Карточка / источник"] * 5, [row + [""] * (5-len(row)) for row in rows], (1, 1, 1, 1, 1), compact=True)
        sub("Подробные карточки Windows")
        for item in system_matches:
            cve_detail(item)
    elif audit.get("os_catalog_status") == "explicit_rules_only":
        brief("При проверке явных условий совпадений по версиям Windows нет.")
    if pending := audit.get("applicability_review"):
        sub("Условия, требующие проверки или исключённые производителем")
        table(["Запись", "Решение и условие"], [(
            Paragraph(f'<a href={quoteattr(source_url(item["id"]))} color="{report_theme.LINK_HEX}">{escape(item["id"])}</a>', cell),
            " · ".join(filter(None, (item["product"], item["version"],
                windows_audit.APPLICABILITY_LABELS[item["status"]], item["reason"], *review_criteria(item))))
        ) for item in pending], (108, 401))
    if catalog_note := audit.get("os_catalog_note"):
        brief(catalog_note)
    if legacy_oval := audit.get("legacy_oval"):
        confirmed = legacy_oval.get("counts", {}).get("true", 0)
        brief(f"OVAL по системным файлам · сработало {num(confirmed)} из {num(legacy_oval['total'])}.")
    brief("БДУ оценивается первой. CVE дополняет "
          "применимую карточку БДУ или служит самостоятельным источником. Применимость определяется сопоставлением диапазонов "
          "версий. Связь с БДУ берётся из типизированного идентификатора CVE карточки. Описания сохранены "
          "на языке публикации поставщика.")
    if bdu := sources.get("bdu"):
        count = bdu.get("record_count")
        coverage = "полная выгрузка" if bdu.get("coverage") == "complete" else "выборка"
        cards = f" · {num(count)} карточек" if isinstance(count, int) else ""
        linked_cves = {item["id"] for item in cve_matches if item.get("bdu_ids")}
        linked_bdu = {identifier for item in cve_matches for identifier in item.get("bdu_ids", [])}
        brief(f"БДУ ФСТЭК · {coverage}{cards}. Подтверждены ссылки для {num(len(linked_cves))} CVE "
              f"из {num(len(linked_bdu))} карточек БДУ.")
    table(["Источник", "Редакция", "Охват"], [(name.upper(), revision.get("revision_label"), revision.get("coverage"))
          for name, revision in sources.items()], (108, 282, 119))
    if catalog_notice:
        brief(catalog_notice)
    linked = [item for item in matches if not item["id"].startswith("BDU:") and item.get("bdu_ids")]
    if linked:
        sub("Подтверждённые идентификаторы БДУ")
        table(["CVE", "Идентификаторы в карточках БДУ"], [
            (cve_cell(item), ", ".join(item["bdu_ids"])) for item in linked
        ], (168, 341))
    elif "bdu" in sources:
        brief("В доступной редакции БДУ нет типизированных связей для CVE, совпавших по версиям этого узла.")
    if sources.get("bdu", {}).get("coverage") == "selection":
        brief("Количество связей БДУ зависит от охвата загруженной выборки.")

    section("inventory", "9. Полная инвентаризация ПО")
    data = []
    for row in tables["software"]:
        kind = row.get("kind", "application")
        evidence = row.get("evidence", [])
        assessment = assessment_for(row)
        cves = ", ".join(assessment["ids"]) or APPLICATION_STATE[assessment["status"]]
        bdu_ids = ", ".join(assessment.get("bdu_ids", [])) or "—"
        product = row["name"] + " · " + managed_inventory.WINDOWS_SOFTWARE_GROUPS.get(kind, kind)
        if kind == "file":
            for item in evidence:
                observed = " · ".join(filter(None, (item["reference"], item.get("observed_at"),
                                                     "предыдущий проход" if item.get("previous_pass") else "")))
                data.append((product, row["version"], observed, bdu_ids, cves))
        else:
            references = ", ".join(dict.fromkeys(managed_inventory.WINDOWS_SOURCES.get(item["source"], "")
                                                 for item in evidence))
            values = row.get("vendor") or row.get("architecture") or ""
            if kind in ("appx", "framework") and evidence:
                values = evidence[0]["reference"] + f' · регистраций {evidence[0].get("registrations", "—")}'
            elif kind == "service" and evidence:
                values = evidence[0]["reference"] + " · " + evidence[0].get("scope", "")
            data.append((product, row["version"], " · ".join(filter(None, (values, references))), bdu_ids, cves))
    table(["Название и тип", "Версия", "Доказательство", "БДУ", "CVE / статус"], data,
          (115, 73, 131, 100, 90), compact=True)
    if conflicts := audit.get("version_disagreements"):
        sub("Расхождения версий по источникам")
        table(["Продукт", "Наблюдения"], [
            (f"{item['product']} · {item['vendor']}", " / ".join(version_evidence_labels(
                {"version_evidence": item["observations"]})))
            for item in conflicts
        ], (146, 363))
    files = report.get("software_coverage", {}).get("files", {})
    if files.get("all_local_disks"):
        brief(f"Обход локальных дисков · {', '.join(files.get('roots', [])) or '—'} · "
              f"файлов {num(files.get('files_seen', 0))}, каталогов {num(files.get('directories_seen', 0))}, "
              f"бинарных файлов {num(files.get('binaries_seen', 0))}. Ошибок чтения {num(files.get('errors', 0))}, "
              f"точек перенаправления пропущено {num(files.get('reparse_skipped', 0))}.")
    if report.get("software_coverage"):
        table(["Источник", "Собранные записи", "Статус"], [
            (managed_inventory.WINDOWS_SOURCES[source], row["records"],
             managed_inventory.SOFTWARE_COVERAGE_LABELS[row["status"]])
            for source, row in report["software_coverage"].items()
        ], (232, 132, 145))
    brief("SHA-256 снимка · " + str(snapshot.get("sha256", "—")))

    return content


def render(snapshot):
    if snapshot["report"].get("linux_oval"):
        return oval_export.render_pdf(linux_report_context(snapshot))
    result = BytesIO()
    doc = AuditDocument(result, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=52, bottomMargin=39,
                        title="AuditLedger | Аудит защищённости")

    def page(canvas, document):
        w, h = A4
        canvas.setFillColor(report_theme.GRAPHITE)
        canvas.rect(0, h-35, w, 35, stroke=0, fill=1)
        canvas.setFillColor(report_theme.GOLD)
        canvas.rect(0, h-35, w, 2, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont(pdf_font(), 10)
        canvas.drawString(42, h-22, "AuditLedger")
        canvas.drawRightString(w-42, h-22, "Аудит защищённости")
        canvas.setFont(pdf_font(), 8)
        canvas.setFillColor(report_theme.MUTED)
        canvas.drawString(42, 22, str(snapshot["asset"]))
        canvas.drawRightString(w-42, 22, str(document.page))

    doc.multiBuild(pdf_story(snapshot), onFirstPage=page, onLaterPages=page)
    return result.getvalue()


if __name__ == "__main__":
    sys.stdout.buffer.write(render(json_document(sys.stdin.buffer.read())))
