"""Читает и оценивает узел Windows, на котором выполняется административный CLI."""

import ctypes
import os
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException

from . import bdu_assessment, managed_audit_report, managed_collectors, managed_inventory, protected_files, windows_audit
from .db import connect
from .model import canonical, sha256
from .sources.base import CatalogError


def observe():
    status, raw = managed_collectors.read_local_windows()
    if status != "collected":
        raise CatalogError("Локальный сбор инвентаризации Windows завершился ошибкой.")
    report = managed_inventory.windows_report(raw)
    if not report.get("host") or report["host"].casefold() != os.getenv("COMPUTERNAME", "").casefold():
        raise CatalogError("Сборщик вернул данные другого Windows-узла.")
    report["audit"] = windows_audit.collect_sections(
        lambda script: managed_collectors.read_local_windows(script=script), "127.0.0.1", report["host"], probe_ports=False
    )
    if any(row["status"] != "collected" for row in report["audit"]["sections"].values()):
        report["warnings"].append("windows_audit_incomplete")
    return report


def export(output, kind):
    if not protected_files.export_command():
        raise CatalogError("Для локального отчёта настройте открытые ключи получателей age.")
    if output.suffixes[-2:] != ["." + kind, ".age"] or output.exists():
        raise CatalogError(f"Укажите новый путь с расширением .{kind}.age.")
    report = observe()
    with connect() as db:
        db.execute("SET LOCAL statement_timeout = '120s'")
        revisions = windows_audit.catalog_revisions(db)
        if not revisions:
            raise CatalogError("Для локальной оценки нужен опубликованный каталог БДУ или CVE.")
        cards = bdu_assessment.cards(db, revisions, bdu_assessment.selected_names(report))
        records = windows_audit.published_catalog(db, revisions, windows_audit.catalog_names(report))
        managed_inventory.assess_windows(db, report, revisions, records, cards)
    snapshot = {
        "id": str(uuid4()), "asset": "127.0.0.1", "hostname": report["host"], "transport": "local",
        "identity": "Windows · администратор" if ctypes.windll.shell32.IsUserAnAdmin() else "Windows · обычный процесс",
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "report": report,
        "sha256": sha256(canonical(report)),
    }
    if kind == "pdf":
        raw = managed_audit_report.render_in_worker(snapshot)
    elif kind == "html":
        raw = managed_audit_report.render_html(snapshot)
    else:
        raw = canonical(snapshot)
    try:
        data = protected_files.download(raw, "application/octet-stream", output.name.removesuffix(".age")).body
    except HTTPException as exc:
        raise CatalogError("Не удалось зашифровать локальный отчёт.") from exc
    with output.open("xb") as stream:
        stream.write(data)
    audit = report["audit"]
    return {"id": snapshot["id"], "captured_at": snapshot["captured_at"], "sha256": sha256(data),
            "hostname": report["host"], "os": report["os"], "build": report["build"],
            "transport": snapshot["transport"], "identity": snapshot["identity"], "software": len(report["software"]),
            "updates": len(report["updates"]), "sections": {name: value["status"] for name, value in audit["sections"].items()},
            "warnings": report["warnings"], "config_findings": len(audit["findings"]),
            "catalog_matches": len(audit["vulnerability_matches"]), "bdu_only": len(audit["bdu_only"]),
            "catalogs": audit["catalogs"], "os_catalog_status": audit["os_catalog_status"]}
