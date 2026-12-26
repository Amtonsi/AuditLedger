"""Нормализует локально собранные факты о Windows для серверного механизма оценки."""

import re
from datetime import datetime
from types import SimpleNamespace

from psycopg.errors import LockNotAvailable, QueryCanceled

from . import bdu_assessment, managed_inventory, node_identity, windows_audit, windows_legacy, windows_platform
from .model import canonical
from .sources.base import CatalogError, json_document


FORMAT = "windows-snapshot"
COLLECTOR = "auditledger-windows-offline/1"
MAX_BYTES = 32 * 1024 * 1024
MAX_BATCH = 32


_LEGACY_SYSTEM_FILES = [r"System32\netapi32.dll", r"System32\drivers\mrxsmb.sys"]


def _capture_time(timestamp):
    captured = datetime.fromisoformat(timestamp)
    if captured.tzinfo is None:
        raise ValueError("Timezone required")
    # Windows can emit 100 ns ticks. datetime validates the date and offset, but
    # silently truncates the fractional seconds at six decimal places.
    stamp = captured.isoformat(timespec="seconds")
    precision = re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}"
                             r"\.([0-9]{7,})(?:Z|[+-][0-9]{2}:[0-9]{2})", timestamp)
    if precision:
        fraction = precision[1].rstrip("0")
        if len(fraction) > 6:
            return stamp[:19] + "." + fraction.ljust(9, "0") + stamp[19:]
    return captured.isoformat()


def _sample_with_missing(section, value, expected, missing):
    known = len(expected) - len(missing)
    status = "unavailable" if not known else "partial" if missing else "collected"
    return {**section, "status": status, "value": {**value, "missing": missing}}


def _process_sample(section, value):
    total = value.get("total")
    if type(total) is not int or not 0 <= total < 2**64:
        return section  # Other collectors may use a format without a process count.
    rows = value.get("entries")
    if not isinstance(rows, list):
        return {**section, "status": "partial"}
    listed = len(rows) == total and value.get("enumeration", "complete") == "complete"
    entries, missing, inapplicable = [], [], []
    for row in rows:
        if not isinstance(row, dict):
            listed = False
            entries.append(row)
            continue
        pid, path = row.get("pid"), row.get("path")
        if type(pid) is not int or not 0 <= pid < 2**32:
            listed, pid = False, None
        if isinstance(path, str) and path.strip():
            status = "collected"
        elif pid in (0, 4):
            status = "not_applicable"
            inapplicable.append(pid)
        else:
            status = "unavailable"
            missing.append(pid)
        entries.append({**row, "path_status": status})
    return {**section, "status": "collected" if listed and not missing else "partial", "value": {
        **value, "entries": entries, "enumeration": "complete" if listed else "partial",
        "missing_executable_path": missing, "executable_path_not_applicable": inapplicable,
    }}


def _offline_sections(sections, *, xp):
    # Mirror the native snapshot importer. Never edit sections inherited from a previous walk.
    normalized = dict(sections)
    for name in ("processes", "smb", "remote_desktop", "system_files"):
        section = sections.get(name)
        value = section.get("value") if isinstance(section, dict) else None
        if not isinstance(value, dict):
            continue
        if name == "processes":
            if section.get("status") in ("collected", "partial"):
                normalized[name] = _process_sample(section, value)
            continue
        if name == "system_files":
            expected = _LEGACY_SYSTEM_FILES
            if value.get("scope") != "system_sample" or value.get("expected") != expected:
                continue
            rows = value.get("files")
            rows = rows if isinstance(rows, list) else []
            missing = [path for path in expected if not any(
                isinstance(row, dict) and row.get("relative_path") == path
                and isinstance(row.get("version"), str) and row["version"].strip() for row in rows)]
        else:
            if name == "smb":
                expected = ("server_sign", "client_sign")
            elif xp:
                value = {**value, "nla": "not_applicable"}
                expected = ("enabled",)
            else:
                expected = ("enabled", "nla")
            missing = [field for field in expected if type(value.get(field)) is not bool]
        normalized[name] = _sample_with_missing(section, value, expected, missing)
    return normalized


def _legacy_service(row):
    pid = row.get("pid")
    return {
        "name": row["name"], "display": row.get("display_name"),
        "state": row.get("state"), "startup": row.get("start_mode"),
        "identity": row.get("identity") if isinstance(row.get("identity"), str) else None,
        "binary": row.get("binary") if isinstance(row.get("binary"), str) else None,
        "pid": pid if type(pid) is int and 0 <= pid < 2**32 else None,
    }


def _legacy_account(row):
    sid = row.get("sid")
    rid = None
    if isinstance(sid, str) and re.fullmatch(r"S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}", sid):
        parts = [int(value) for value in sid.split("-")[4:]]
        if all(value < 2**32 for value in parts):
            rid = parts[-1]
    # WSH stores a flag where the newer schema stores a timestamp.
    expires = row.get("password_expires")
    if type(expires) is not bool:
        expires = row.get("password_expires_flag")
    return {**row, "enabled": not row["disabled"] if type(row.get("disabled")) is bool else None,
            "password_expires_flag": expires if type(expires) is bool else None, "builtin_rid": rid}


def parse(raw, asset, expected_hostname=None, *, file_walk_scope=None, file_walk_previous=None):
    # Входные данные устаревшего WSH и современного PowerShell различаются по структуре. Сохранять их фактическое
    # покрытие перед передачей обоих отчётов одному модулю оценки Windows.
    doc = json_document(raw)
    if not isinstance(doc, dict) or doc.get("platform") != "windows":
        raise CatalogError("Ожидается JSON-снимок сборщика Windows.")
    if doc.get("format") == windows_legacy.COLLECTOR:
        legacy = windows_legacy.parse_capture(raw)
        report = {**legacy, "warnings": [], "manager": "registry"}
        role = legacy["role"]
        coverage = legacy["coverage"]
        sections = {"build": {"status": "partial", "value": {
            "version": report["release"], "build": report["build"], "service_pack": report["service_pack"]}},
            "system_files": {"status": "unavailable", "value": {
                "scope": "system_sample", "expected": list(_LEGACY_SYSTEM_FILES),
                "files": [row for row in doc.get("system_files", [])
                          if isinstance(row, dict) and isinstance(row.get("path"), str)]}}}
        services = [_legacy_service(row)
                    for row in legacy["services"] if isinstance(row.get("name"), str) and row["name"]]
        accounts = [_legacy_account(row)
                    for row in legacy["local_accounts"] if isinstance(row.get("name"), str) and row["name"]]
        sections["services"] = {"status": coverage["services"], "value": {"entries": services}}
        sections["local_accounts"] = {"status": coverage["local_accounts"], "value": {"accounts": accounts}}
        for name in ("smb", "remote_desktop"):
            entry = doc.get("configuration")
            values = entry.get(name) if isinstance(entry, dict) else None
            if isinstance(values, dict):
                flags = {key: value for key, value in values.items() if type(value) is bool}
                if flags:
                    sections[name] = {"status": "partial", "value": flags}
        for key in ("assessment", "oval", "oval_findings", "configuration_findings", "local_accounts", "services"):
            report.pop(key, None)
    elif doc.get("format") == COLLECTOR:
        facts = doc.get("inventory")
        sections = doc.get("sections")
        if not isinstance(facts, dict) or not isinstance(sections, dict):
            raise CatalogError("В снимке отсутствуют сведения об инвентаризации или разделах аудита.")
        try:
            report = managed_inventory.windows_report(canonical(facts), file_walk_scope=file_walk_scope,
                                                      file_walk_previous=file_walk_previous)
        except (TypeError, ValueError, AttributeError) as exc:
            raise CatalogError("Некорректные сведения об инвентаризации Windows.") from exc
        if doc.get("file_walk_only") is True:
            files = report.get("software_coverage", {}).get("files", {})
            if not file_walk_previous or not files.get("resumed"):
                raise CatalogError("Файловый проход не связан с сохранённым снимком.")
            sections = file_walk_previous["audit"]["sections"]
            report["software"] = ([row for row in file_walk_previous["software"] if row["kind"] != "file"]
                                  + report["software"])
            report["software_coverage"] = {**file_walk_previous["software_coverage"], "files": files}
            report["updates"] = file_walk_previous["updates"]
            # Older file-only chunks may omit the base inventory. Never
            # overwrite an explicit new observation, even an unavailable one.
            if "registry_facts" not in facts:
                prior = managed_inventory.windows_registry_facts(file_walk_previous.get("registry_facts"))
                if prior:
                    report["registry_facts"] = prior
                    report["registry_facts_inherited"] = True
                    if file_walk_previous.get("registry_facts_inherited"):
                        observed = file_walk_previous.get("registry_facts_at")
                    elif file_walk_previous.get("facts_time_source") == "received":
                        observed = None
                    else:
                        observed = file_walk_previous.get("facts_captured_at")
                    try:
                        known = datetime.fromisoformat(observed).tzinfo is not None
                    except (TypeError, ValueError):
                        known = False
                    report["registry_facts_at"] = observed if known else None
            report["warnings"] = [warning for warning in file_walk_previous["warnings"]
                                  if warning not in ("windows_software_incomplete", "windows_audit_incomplete")]
            if any(item["status"] in ("partial", "unavailable") for item in report["software_coverage"].values()):
                report["warnings"].append("windows_software_incomplete")
        profile = windows_platform.from_report(report)
        if not profile:
            raise CatalogError("Снимок не содержит согласованных сведений о версии Windows.")
        role = profile.role
        report["collector"] = COLLECTOR
        if (timestamp := doc.get("captured_at")) is not None:
            try:
                report["facts_captured_at"] = _capture_time(timestamp)
            except (TypeError, ValueError) as exc:
                raise CatalogError("Дата сбора в снимке Windows указана неверно.") from exc
    else:
        raise CatalogError("Версия формата снимка Windows не поддерживается.")
    host = report["host"]
    identity = node_identity.snapshot_names(doc, host)
    if not host:
        raise CatalogError("Имя Windows в снимке не соответствует источнику.")
    if expected_hostname:
        observed = {node_identity.dns_name(value) or value.rstrip(".").casefold()
                    for value in (host, identity["dns_name"], identity["netbios_name"]) if value}
        expected = node_identity.dns_name(expected_hostname) or expected_hostname.rstrip(".").casefold()
        if expected not in observed:
            raise CatalogError("Имя Windows в снимке не соответствует источнику.")
    report["node_identity"] = identity
    platform = windows_platform.from_report(report)
    sections = _offline_sections(sections, xp=bool(platform and platform.build[0] < 6))
    sections = windows_audit.normalize_sections(sections, role=role)
    # Отсутствующие свидетельства остаются недоступными. Чтение автономного экспорта никогда не должно обращаться по его адресу.
    sections = {key: sections.get(key, {"status": "unavailable"}) for key in windows_audit.SECTIONS}
    windows_audit.mark_inapplicable_sections(sections, platform)
    if any(entry["status"] in ("partial", "unavailable") for entry in sections.values()):
        report["warnings"].append("windows_audit_incomplete")
    report["audit"] = {"sections": sections, "ports": windows_audit.describe_ports(sections, asset, probe=False),
                       "findings": windows_audit.findings(sections)}
    return report


def store(db, operation_id, project_id, source, report, evidence, *, catalog_revisions=None):
    # Сохранять подписанные сведения о происхождении рядом с оценёнными фактами, в том числе в зашифрованном снимке.
    report["input_signature"] = evidence
    revisions, cards, records = read_catalogs(db, report, catalog_revisions)
    outcome = {"asset": source.asset, "hostname": report["host"], "platform": "windows",
               "transport": "offline", "status": "complete"}
    stored = {"outcomes": [], "received": 0}
    managed_inventory.store_batch(db, {"id": operation_id, "project_id": project_id}, stored,
                                  [(outcome, report, SimpleNamespace(username=evidence["name"]))],
                                  (revisions, records), bdu_cards=cards)
    return outcome["report"]


def read_catalogs(db, report, selected):
    # Чтение с истёкшим временем ожидания прерывает свою точку сохранения. Снимок и остальной каталог
    # по-прежнему можно обработать во внешней транзакции записи.
    try:
        with db.transaction():
            revisions = windows_audit.catalog_revisions(db, selected=selected)
    except (QueryCanceled, LockNotAvailable):
        report["warnings"].extend(("windows_bdu_unavailable", "windows_cve_unavailable"))
        return {}, [], []

    cards, records = [], []
    try:
        with db.transaction():
            cards = bdu_assessment.cards(db, revisions, bdu_assessment.selected_names(report))
    except (QueryCanceled, LockNotAvailable):
        report["warnings"].append("windows_bdu_unavailable")
    try:
        with db.transaction():
            records = windows_audit.published_catalog(db, revisions, windows_audit.catalog_names(report))
    except (QueryCanceled, LockNotAvailable):
        report["warnings"].append("windows_cve_unavailable")
    return revisions, cards, records
