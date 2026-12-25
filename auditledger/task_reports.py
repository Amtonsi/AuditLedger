"""Формирует отчёты завершённых задач и публикует на сервере экспорты, разрешённые пользователем."""

import os
import re
import tempfile
from pathlib import Path

from . import managed_run_report, oval, pipeline_report, protected_files, report_templates, snapshot_storage, task_compare
from .sources.base import CatalogError


def export_destination(name):
    if not re.fullmatch(r"[\w-][\w .-]{0,79}", name) or name.endswith((".", " ")):
        raise CatalogError("Укажите имя существующей подпапки каталога отчётов.")
    root = Path(os.getenv("AUDIT_REPORT_EXPORT_ROOT", ""))
    if not root.is_absolute() or not root.is_dir():
        raise CatalogError("Администратор сервера должен настроить AUDIT_REPORT_EXPORT_ROOT.")
    target = root / name
    try:
        resolved = target.resolve()
        if not resolved.is_dir() or target.is_symlink() or target.is_junction() or resolved.parent != root.resolve():
            raise CatalogError("Подпапка отчётов должна быть обычным каталогом в настроенном корне.")
    except OSError as exc:
        raise CatalogError("Каталог отчётов недоступен.") from exc
    return resolved


def render(db, saved, format, *, template=None):
    if "managed_inventory" not in saved["result"]:
        findings = []
        if template and format != "xml" and "findings" in template["sections"]:
            findings = pipeline_findings(db, saved, template)
        return pipeline_report.render(saved, format, template=template, findings=findings)
    rows = db.execute("""
        SELECT id, project_id, operation_id, host(asset) AS asset, hostname, platform, transport, identity,
               captured_at, report, sha256
        FROM managed_inventory_snapshots
        WHERE project_id = %s AND operation_id = %s ORDER BY asset, id
    """, (saved["project_id"], saved["id"])).fetchall()
    return managed_run_report.render(saved, [snapshot_storage.open_snapshot(row) for row in rows], format, template=template)


def pipeline_findings(db, saved, template):
    sources = {report_id: item["asset"] for item in saved["result"].get("outcomes", ())
               if (report_id := task_compare.linked_oval(item, saved["project_id"]))}
    if not sources:
        return []
    reports = db.execute("SELECT id, asset, report FROM oval_reports WHERE project_id = %s AND id = ANY(%s)",
                         (saved["project_id"], list(sources))).fetchall()
    rows = []
    for report in reports:
        asset = report["asset"]
        if asset != sources[report["id"]]:
            continue
        rows.extend((asset, ", ".join(item.get("references", ())) or item["id"], item.get("title", ""),
                     report_templates.SEVERITIES[report_templates.severity_level(item)])
                    for item in report["report"]["results"] if oval.is_vulnerability(item) and item["result"] == "true"
                    and report_templates.selected_level(item, template))
    severity_rank = {label: rank for rank, label in enumerate(report_templates.SEVERITIES.values())}
    return sorted(rows, key=lambda row: (severity_rank[row[3]], *row[:3]))


def save(db, saved, directory, format):
    template = saved["payload"].get("report_template") if format != "xml" else None
    content = render(db, saved, format, template=template)
    data, _, name = protected_files.prepare_export(content, pipeline_report.MEDIA_TYPES[format],
                                                  f"auditledger-task-{saved['id']}.{format}")
    if isinstance(data, str):
        data = data.encode("utf-8")
    destination = export_destination(directory)
    fd, temporary = tempfile.mkstemp(prefix=".report-", dir=destination)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        final = destination / name
        try:
            if os.name == "nt":
                os.rename(temporary, final)
            else:
                os.link(temporary, final)
        except FileExistsError as exc:
            raise CatalogError("Файл этого запуска уже существует в каталоге отчётов.") from exc
    finally:
        Path(temporary).unlink(missing_ok=True)
    result = {"status": "saved", "directory": directory, "file": name}
    if template:
        result["template"] = template["name"]
    return result
