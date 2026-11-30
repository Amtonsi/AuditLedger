"""Versioned XML for importing AuditLedger assessment events into a SIEM."""

from typing import Literal
from xml.etree.ElementTree import Element, SubElement, indent, tostring

from .consolidation import MAX_FINDINGS, clean
from .model import sha256
from .sources.base import CatalogError


Selection = Literal["all", "confirmed", "uncertain"]
SELECTIONS = {"all": "Все результаты", "confirmed": "Подтверждённые уязвимости",
              "uncertain": "Недостаточно данных и ошибки"}
MAX_BATCH = 20


def included(finding, template):
    policy = finding.kind in ("patch", "compliance")
    if policy and not template["policies"]:
        return False
    if template["selection"] == "confirmed":
        return not policy and finding.status in ("true", "affected")
    if template["selection"] == "uncertain":
        return finding.status in ("unknown", "error", "not evaluated")
    return True


def render(project, template, reports):
    if sum(report.counts()["findings"] for report in reports) > MAX_FINDINGS:
        raise CatalogError("В выбранных запусках слишком много результатов. Выберите меньше файлов.")
    root = Element("auditledger_siem", version="1", project_id=str(project), template_id=str(template["id"]),
                   template=clean(template["name"], True), selection=template["selection"])
    for report in reports:
        run = SubElement(root, "run", id=str(report.run), origin_project=str(report.origin_project),
                         started_at=report.started.isoformat(), finished_at=report.finished.isoformat(),
                         title=report.title, scope=report.scope)
        for name, revision in sorted(report.catalogs.items()):
            SubElement(run, "catalog", name=name, revision=str(revision))
        for key, value in report.counts().items():
            SubElement(run, "count", name=key).text = str(value)
        for node in report.nodes:
            attributes = {"asset": node.asset, "source": node.source, "source_key": node.source_key,
                          "kind": node.kind, "status": str(node.status), "imported": str(node.imported).lower(),
                          "evaluated": str(node.evaluated).lower()}
            if node.platform:
                attributes["platform"] = node.platform
            if node.report_id:
                attributes.update(report_id=str(node.report_id), input_sha256=node.input_sha256)
            group = SubElement(run, "node", attributes)
            if template["diagnostics"] and node.message:
                SubElement(group, "message").text = node.message
            for index, finding in enumerate(node.findings):
                if not included(finding, template):
                    continue
                identity = f"{report.origin_project}/{report.run}/{node.source_key}/{node.report_id}/{index}"
                event = SubElement(group, "event", id=sha256(identity.encode("utf-8")), rule_id=finding.identifier,
                                   kind=finding.kind, status=finding.status)
                if finding.version:
                    event.set("rule_version", finding.version)
                if finding.instance:
                    event.set("instance", finding.instance)
                if template["titles"] and finding.title:
                    SubElement(event, "title").text = finding.title
                if template["references_enabled"]:
                    for reference in finding.references:
                        SubElement(event, "reference").text = reference
                if template["diagnostics"] and finding.detail:
                    SubElement(event, "detail").text = finding.detail
    indent(root)
    return tostring(root, encoding="utf-8", xml_declaration=True)
