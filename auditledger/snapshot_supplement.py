"""Заполняет пробелы в аудите Windows данными из проверенных автономных экспортов проекта."""

from collections import Counter
from datetime import datetime, timedelta, timezone

from . import managed_inventory, node_identity, snapshot_storage, windows_audit, windows_platform
from .snapshot_time import in_window, instant_key
from .sources.base import CatalogError


MAX_AGE = timedelta(hours=24)
TRANSPORT_LABELS = {"rpc": "WMI/RPC", "winrm": "WinRM HTTPS", "winrm-http": "WinRM HTTP",
                    "ssh": "SSH", "offline": "Подписанный снимок", "smb": "SMB", "agent": "Агент HTTPS"}
REJECTION_LABELS = {"invalid": "не удалось прочитать снимок или проверить подпись",
                    "identity": "имя или сборка Windows не совпали",
                    "time": "время сбора отсутствует, снимок устарел или датирован будущим",
                    "conflict": "есть разные снимки с одинаковым временем сбора"}


def stored_sources(db, project, asset):
    return db.execute("""
        SELECT id, project_id, operation_id, host(asset) AS asset, report, sha256
        FROM managed_inventory_snapshots
        WHERE project_id = %s AND asset = %s AND origin_snapshot_id IS NULL AND transport = 'offline'
          AND coalesce(facts_captured_at, captured_at) >= now() - %s
        ORDER BY coalesce(facts_captured_at, captured_at) DESC, id
    """, (project, asset, MAX_AGE)).fetchall()


def missing_sections(report):
    sections = report.get("audit", {}).get("sections", {})
    return {key for key in windows_audit.SECTIONS if key != "build"
            and sections.get(key, {}).get("status", "unavailable") == "unavailable"} if sections else set()


def same_host(live, snapshot, observed_name):
    current = windows_platform.from_report(live)
    candidate = windows_platform.from_report(snapshot)
    if not current or not candidate:
        return False
    for attribute in ("family", "build", "architecture", "role"):
        if getattr(current, attribute) != getattr(candidate, attribute):
            return False
    for attribute in ("service_pack", "revision"):
        left, right = getattr(current, attribute), getattr(candidate, attribute)
        if left is not None and right is not None and left != right:
            return False
    host = live.get("host")
    saved = snapshot.get("node_identity")
    observed = live.get("node_identity", {})
    if not isinstance(saved, dict) or not isinstance(observed, dict):
        return False
    identity = node_identity.snapshot_names(saved, "")
    # A shared short name cannot outweigh an explicit domain conflict, even
    # when one of the reports has no full name of its own.
    names = (host, observed_name, observed.get("dns_name"), snapshot.get("host"), identity["dns_name"])
    if len({dns for name in names if "." in (dns := node_identity.dns_name(name))}) > 1:
        return False
    short = node_identity.netbios_name(observed.get("netbios_name"))
    if short and identity["netbios_name"] and short != identity["netbios_name"]:
        return False
    if not (node_identity.dns_name(host) or node_identity.netbios_name(host)):
        return False
    # Match each name independently. A list passed to matches() allows any
    # single short name to win, masking contradictory recorded hostnames.
    return all(node_identity.matches([name], identity) for name in (host, observed_name, snapshot.get("host")))


def fill(report, outcome, observed_name, sources, *, read_warning=False, now=None):
    missing = missing_sections(report)
    if not missing:
        return
    now = now or datetime.now(timezone.utc)
    earliest, latest = instant_key((now - MAX_AGE).isoformat()), instant_key(now.isoformat())
    rejected = Counter()
    candidate = None
    conflict = False
    for source in sources:
        if source["asset"] != outcome["asset"]:
            continue
        try:
            snapshot = snapshot_storage.open_snapshot(source)["report"]
            proof = snapshot.get("input_signature")
            if proof is None:
                rejected["invalid"] += 1
                continue
            captured = instant_key(snapshot.get("facts_captured_at"))
            signed = instant_key(proof["signed_at"])
        except (CatalogError, KeyError, AttributeError, TypeError, ValueError):
            rejected["invalid"] += 1
            continue
        if not in_window(captured, earliest, latest) or signed is None or captured > signed:
            rejected["time"] += 1
        elif not same_host(report, snapshot, observed_name):
            rejected["identity"] += 1
        elif candidate is None or captured > candidate[0]:
            candidate = captured, proof, snapshot
            conflict = False
        elif captured == candidate[0]:
            previous_proof = candidate[1]
            if proof.get("payload_sha256", proof["sha256"]) != previous_proof.get("payload_sha256", previous_proof["sha256"]):
                conflict = True
    if candidate is None and not rejected and not read_warning:
        return
    receipt = report["collection"]
    supplementary = receipt["supplement"] = {"rejected": dict(rejected), "read_warning": read_warning}
    if candidate is None:
        return
    if conflict:
        supplementary["rejected"]["conflict"] = 1
        return
    _, proof, snapshot = candidate
    original = receipt["sections"].copy()
    audit = report["audit"]
    sections = snapshot["audit"]["sections"]
    adopted = [key for key in windows_audit.SECTIONS if key in missing and
               sections[key]["status"] in ("collected", "partial")]
    supplementary.update(captured_at=snapshot["facts_captured_at"], signature=proof, adopted=adopted,
                         sections={key: section["status"] for key, section in sections.items()},
                         original=original, original_reasons={
                             key: section["reason"] for key, section in audit["sections"].items()
                             if key in adopted and section.get("reason")
                         })
    if not adopted:
        return
    audit["sections"].update({key: sections[key] for key in adopted})
    audit["findings"] = windows_audit.findings(audit["sections"])
    offline_ports = {key: sections[key] for key in ("tcp", "udp") if key in adopted}
    if offline_ports:
        audit["ports"].extend(windows_audit.describe_ports(
            {**offline_ports, "smb": audit["sections"].get("smb", {})}, outcome["asset"], probe=False))
    # Сохранять базовый транспорт, добавляя покрытие и происхождение для объединённого результата.
    receipt["sections"].update({key: sections[key]["status"] for key in adopted})
    # Build cannot be adopted, but a missing build still makes the audit incomplete.
    if (windows_audit.SECTIONS.keys() <= audit["sections"].keys()
            and all(row.get("status") in ("collected", "not_applicable") for row in audit["sections"].values())):
        report["warnings"] = [item for item in report["warnings"] if item != "windows_audit_incomplete"]
    elif "windows_audit_incomplete" not in report["warnings"]:
        report["warnings"].append("windows_audit_incomplete")
    outcome["status"] = "partial" if report["warnings"] else "complete"


def _coverage_counts(key, entry):
    """Summarize only recorded rows, without inventing zeroes for absent lists."""
    value = entry.get("value")
    if entry.get("status") not in ("partial", "collected") or not isinstance(value, dict):
        return []
    fields = {
        "hardware": (("processors", "Процессоры"), ("disks", "Диски"), ("interfaces", "Интерфейсы")),
        "services": (("entries", "Службы"),),
        "local_accounts": (("accounts", "Учётные записи"),),
        "processes": (("entries", "Процессы"),),
    }
    counts = []
    for field, name in fields.get(key, ()):
        rows = value.get(field)
        if not isinstance(rows, list):
            continue
        items = [item for item in rows if isinstance(item, dict)]
        if rows and not items:
            continue
        text = f"{name} · {len(items)}"
        if key == "processes":
            total = value.get("total")
            if type(total) is int and len(items) < total < 2**64:
                text += f" из {total}"
        counts.append(text)
        if key == "processes":
            for status, label in (("collected", "Путь доступен"), ("unavailable", "Путь недоступен"),
                                  ("not_applicable", "Путь неприменим")):
                n = sum(item.get("path_status") == status for item in items)
                if n:
                    counts.append(f"{label} · {n}")
    return counts


def coverage_rows(report, transport):
    receipt = report.get("collection") or managed_inventory.inventory_receipt(report, transport)
    supplement = receipt.get("supplement", {})
    audit = report.get("audit", {}).get("sections", {})
    # Older receipts can be missing rows that are still present in the sealed report.
    current = {key: row["status"] for key, row in audit.items()
               if isinstance(row, dict) and row.get("status") in windows_audit.SECTION_STATUS}
    current.update(receipt.get("sections", {}))
    original = supplement.get("original", {})
    primary_transport = receipt.get("transport") or transport
    source = TRANSPORT_LABELS.get(primary_transport, primary_transport)
    signed = supplement.get("sections", {})
    labels = {**windows_audit.SECTIONS, "system": "Идентификация узла", "updates": "Установленные обновления",
              "software": "Инвентаризация ПО", "files.smb": "Файлы в общих папках",
              "registry.wmi": "Чтение реестра Windows",
              **{f"software.{key}": label for key, label in managed_inventory.WINDOWS_SOURCES.items()}}
    statuses = {**managed_inventory.LABELS, **managed_inventory.SOFTWARE_COVERAGE_LABELS,
                **windows_audit.SECTION_STATUS}
    rows = []
    for key, label in labels.items():
        if key not in current:
            continue
        transport_label = {"files.smb": TRANSPORT_LABELS["smb"],
                           "registry.wmi": TRANSPORT_LABELS["rpc"]}.get(key, source)
        wmi_registry = report.get("wmi_registry", {})
        primary_status = (wmi_registry["original"] if key == "software.registry" and wmi_registry.get("used")
                          else original.get(key, current[key] if key not in supplement.get("adopted", ()) else None))
        observations = [f"{transport_label} · {statuses.get(primary_status, '—')}"]
        if key == "software.registry" and wmi_registry.get("used"):
            status = wmi_registry.get("status") or current[key]
            observations.append(f"WMI/RPC · {statuses.get(status, '—')}")
        if key in signed:
            observations.append(f"{TRANSPORT_LABELS['offline']} · {statuses.get(signed[key], '—')}")
        entry = audit.get(key, {})
        reason = entry.get("reason")
        code = entry.get("code")
        notes = [windows_audit.SECTION_REASON.get(reason, "") if isinstance(reason, str) else ""]
        if (entry.get("status") == "unavailable" and isinstance(reason, str)
                and reason in windows_audit.NATIVE_SECTION_REASON and type(code) is int and -(2**31) <= code < 2**32):
            notes.append(f"Код Windows · {code}")
        if key == "software.appx" and report.get("software_coverage", {}).get("appx", {}).get("scope") == "current-user":
            notes.append("Только текущий пользователь")

        value = entry.get("value")
        scope = value.get("scope") if isinstance(value, dict) else None
        if scope == "registry_sample":
            notes.append("Список из реестра. Текущее состояние служб недоступно.")
        elif scope == "system_sample":
            notes.append("Контрольная выборка системных файлов.")
        notes.extend(_coverage_counts(key, entry))
        note = " · ".join(filter(None, notes))
        adopted = key in supplement.get("adopted", ())
        original_reason = windows_audit.SECTION_REASON.get(supplement.get("original_reasons", {}).get(key))
        if original_reason:
            note = " · ".join(filter(None, (f"{source}: {original_reason}", note)))
        rows.append({"label": label, "observations": observations, "status": statuses.get(current[key], "—"),
                     "note": note, "adopted": adopted})
    return rows
