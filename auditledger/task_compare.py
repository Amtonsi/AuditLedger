"""Сравнивает сохранённые запуски проектов и использует связанные материалы OVAL для подтверждения изменений."""

from collections import Counter, defaultdict
from itertools import groupby
from uuid import UUID

from . import node_sources, oval, oval_compare, snapshot_storage, windows_audit
from .answer_quality import AnswerQuality
from .snapshot_time import instant_key
from .sources.base import CatalogError
from .topology import address_key


MANAGED_REASONS = {
    "unavailable": "Для одного из запусков нет проверенного снимка узла.",
    "identity": "Имя узла или платформа изменились. Требуется подтвердить, что это тот же узел.",
    "scope": "Область или параметры сетевой инвентаризации изменились.",
    "catalogs": "Редакция каталога изменилась или её нельзя установить. Требуется повторная оценка.",
    "facts": "Сохранённые проверки дали разные результаты при сопоставимых правилах.",
    "missing": "Для одной из оценок не записано однозначное свидетельство применимости.",
    "partial": "Сбор завершился частично. Для подтверждения требуется повторная проверка.",
    "chronology": oval_compare.REASONS["chronology"],
    "same": "Применимость подтверждена в обоих снимках.",
}


def scope_key(payload):
    scope = payload.get("scope")
    if scope is None or not payload.get("mode"):
        return None
    bounds = node_sources.range_bounds(scope) if scope else ()
    return (payload["mode"], payload.get("platform"), bounds, payload.get("inventory_group"),
            payload.get("inventory_group_sha256"))


def node_states(result):
    if "node_states" in result:
        return result["node_states"]
    return {item["asset"]: item["status"] for item in result.get("samples", ())}


def by_source(outcomes, stable):
    grouped = defaultdict(list)
    for item in outcomes:
        key = item["source_key"] if stable else item["source"]
        grouped[item["asset"], key].append(item)
    return grouped


def linked_oval(item, project_id):
    prefix = f"/projects/{project_id}/network/node-reports?report_id="
    link = item.get("link") or ""
    if link.startswith(prefix):
        try:
            return UUID(link.removeprefix(prefix))
        except ValueError:
            pass
    return None


def compare(db, project_id, older, newer):
    if older["task_id"] != newer["task_id"]:
        raise CatalogError("Выберите запуски одного задания.")
    if (older["created_at"], older["id"]) >= (newer["created_at"], newer["id"]):
        raise CatalogError("Первый запуск должен быть сделан раньше второго.")
    first, second = older["result"], newer["result"]
    if "managed_inventory" in first or "managed_inventory" in second:
        if "managed_inventory" not in first or "managed_inventory" not in second:
            raise CatalogError("Выберите два запуска сетевой инвентаризации или два запуска с отчётами OVAL.")
        return compare_managed(db, project_id, older, newer)
    baseline = scope_key(older["payload"])
    same_scope = baseline is not None and baseline == scope_key(newer["payload"])
    a, b = node_states(first), node_states(second)
    complete = len(a) == first.get("known") and len(b) == second.get("known")
    addresses = set(a) & set(b)
    shared = len(addresses)
    if same_scope and complete:
        addresses.update(a)
        addresses.update(b)
    nodes = [{"asset": host, "before": a.get(host), "after": b.get(host)}
             for host in sorted(addresses, key=address_key) if a.get(host) != b.get(host)]
    left, right = first.get("outcomes", []), second.get("outcomes", [])
    stable = all(item.get("source_key") for item in (*left, *right))
    left, right = by_source(left, stable), by_source(right, stable)
    counts, findings, compared_hosts = Counter(), [], set()
    skipped = paired = examined = 0
    if same_scope:
        for key in sorted(left.keys() | right.keys()):
            older_items, newer_items = left.get(key, []), right.get(key, [])
            if len(older_items) > 1 or len(newer_items) > 1:
                skipped += 1
                continue
            ids = [linked_oval(items[0], project_id) if items else None for items in (older_items, newer_items)]
            existing_ids = [identifier for identifier in ids if identifier]
            if not existing_ids:
                skipped += 1
                continue
            reports = {row["id"]: row for row in db.execute("""
                SELECT id, asset, platform, input_sha256, created_at, report FROM oval_reports WHERE project_id = %s AND id = ANY(%s)
            """, (project_id, existing_ids)).fetchall() if row["asset"] == key[0]}
            old, new = (reports.get(identifier) for identifier in ids)
            size = sum(len(item["report"]["results"]) for item in (old, new) if item)
            if examined + size > 300_000:
                skipped += 1
                continue
            examined += size
            if old is None or new is None:
                skipped += 1
                existing = old or new
                if existing:
                    for row in existing["report"]["results"]:
                        if not oval.is_vulnerability(row) or row["result"] != "true":
                            continue
                        counts["inconclusive"] += 1
                        findings.append({"asset": key[0], **row, "method": "OVAL", "status": "inconclusive",
                                         "reason": MANAGED_REASONS["unavailable"],
                                         "before_version": row["version"] if old else None,
                                         "after_version": row["version"] if new else None,
                                         "before_provenance": oval_provenance(old) if old else None,
                                         "after_provenance": oval_provenance(new) if new else None})
                continue
            if not comparable_oval(old, new, key[0]):
                skipped += 1
                continue
            rows, node_counts = oval_compare.compare(old["report"], new["report"])
            counts.update(node_counts)
            paired += 1
            compared_hosts.add(key[0])
            findings.extend({"asset": key[0], **row, "method": "OVAL",
                             "reason": (MANAGED_REASONS["catalogs"] if row["reason"] == "catalogs" else
                                        oval_compare.REASONS.get(row["reason"], MANAGED_REASONS["facts"])),
                             "before_version": (row["before"] or {}).get("version"),
                             "after_version": (row["after"] or {}).get("version"),
                             "before_provenance": oval_provenance(old), "after_provenance": oval_provenance(new)}
                            for row in rows
                            if row["status"] in {"introduced", "resolved", "inconclusive"})
    findings.sort(key=lambda item: item["status"] == "inconclusive")
    return {"same_scope": same_scope, "complete": complete, "known": (first.get("known"), second.get("known")),
            "received": (first.get("received"), second.get("received")),
            "coverage_shared": shared, "node_count": len(nodes), "nodes": nodes, "oval": dict(counts), "findings": findings,
            "paired": paired, "compared_hosts": len(compared_hosts), "skipped": skipped,
            "finding_count": sum(counts[key] for key in ("introduced", "resolved", "inconclusive"))}


def comparable_oval(old, new, asset):
    if old["asset"] != asset or new["asset"] != asset or old["platform"] != new["platform"]:
        return False
    a, b = (item["report"].get("host", "").casefold().rstrip(".") for item in (old, new))
    return not a or not b or a == b


def oval_provenance(row):
    evaluation = row["report"].get("evaluation", {})
    reported_at = evaluation.get("facts_at") or row["report"].get("completed_at") or row["created_at"]
    return {"id": str(row["id"]), "sha256": row["input_sha256"], "captured_at": reported_at,
            "revisions": {"oval": evaluation["definitions_sha256"]} if "definitions_sha256" in evaluation else {}}


def identity(snapshot):
    host = snapshot["report"].get("host")
    # Only a missing legacy name may use the stored column. A malformed
    # explicit value must not be treated as evidence of the same computer.
    if host is None or host == "":
        host = snapshot.get("hostname")
    name = host.strip().rstrip(".").lower() if isinstance(host, str) else ""
    return name, snapshot["platform"]


def same_snapshot(before, after):
    """PostgreSQL returns UUIDs. Serialized snapshots use their text form."""
    def source(snapshot):
        origin = snapshot.get("origin_snapshot_id")
        return str(snapshot.get("id") if origin is None else origin).lower()

    if not before or not after:
        return False
    first, second = source(before), source(after)
    try:
        return first == second and str(UUID(first)) == first
    except ValueError:
        return False


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _stored_text(value):
    return value if isinstance(value, str) else None


def _saved_revision(row):
    if not isinstance(row, dict):
        return ""
    revision = row.get("content_sha256") or row.get("id")
    return str(revision) if type(revision) in (str, int) else ""


def catalog_fingerprint(report):
    catalogs = _mapping(_mapping(report.get("audit")).get("catalogs"))
    return {name: _saved_revision(row) for name, row in catalogs.items()}


_FINDING_LISTS = ("vulnerability_matches", "bdu_only", "applicability_review")


def _readable_finding(item):
    if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
        return False
    if any(item.get(k) is not None and not isinstance(item[k], str)
           for k in ("scope", "vendor", "product", "status", "reason")):
        return False
    if item.get("version") is not None and type(item["version"]) not in (str, int):
        return False
    links = item.get("bdu_ids", [])
    if not isinstance(links, list) or not all(isinstance(code, str) for code in links):
        return False
    opinion = item.get("applicability")
    return opinion is None or (isinstance(opinion, dict) and all(
        opinion.get(k) is None or isinstance(opinion[k], str) for k in ("status", "reason")))


def _damaged_audit(report):
    """An optional section can be absent. Count each unreadable section only once."""
    audit = report.get("audit", {})
    if not isinstance(audit, dict):
        return True
    catalogs = audit.get("catalogs", {})
    if not isinstance(catalogs, dict) or any(
        not isinstance(row, dict) or
        (row.get("content_sha256") is not None and not isinstance(row["content_sha256"], str)) or
        (row.get("id") is not None and type(row["id"]) not in (str, int))
        for row in catalogs.values()
    ):
        return True
    for name in _FINDING_LISTS:
        items = audit.get(name, [])
        if not isinstance(items, list) or not all(map(_readable_finding, items)):
            return True
    return False


def _source_time_kind(snapshot):
    """Label a saved source without changing its original comparison timestamp."""
    if snapshot["platform"] != "windows":
        return "recorded"
    report = snapshot["report"]
    stamp = report.get("facts_captured_at")
    if stamp in (None, "") and "facts_time_source" not in report:
        return "recorded"
    instant = instant_key(stamp)
    if not instant or len(instant[1]) > 9:
        return "unverified"
    if report.get("facts_time_source") == "received":
        return "received"
    return "observed" if _observation_stamp(report) else "unverified"


def provenance(snapshot):
    if snapshot is None:
        return None
    report = snapshot["report"]
    oval = report.get("linux_oval") or {}
    fallback = report.get("linux_cpe") or {}
    return {"id": str(snapshot["id"]), "sha256": snapshot.get("sha256"),
            "time_kind": _source_time_kind(snapshot),
            "captured_at": report.get("facts_captured_at") or snapshot.get("captured_at"),
            "origin_id": str(snapshot["origin_snapshot_id"]) if snapshot.get("origin_snapshot_id") else None,
            "revisions": catalog_fingerprint(report) if snapshot["platform"] == "windows" else
                {"oval": oval.get("evaluation", {}).get("definitions_sha256", ""), "nvd-cve": fallback.get("revision", "")}}


def windows_records(snapshot):
    grouped = defaultdict(list)
    if snapshot is None:
        return grouped
    audit = _mapping(snapshot["report"].get("audit"))
    for name in _FINDING_LISTS:
        items = audit.get(name)
        if not isinstance(items, list):
            continue
        for finding in items:
            if not isinstance(finding, dict) or not _stored_text(finding.get("id")):
                continue
            opinion = finding if name == "applicability_review" else _mapping(finding.get("applicability"))
            scope = _stored_text(finding.get("scope"))
            vendor = _stored_text(finding.get("vendor")) or ("microsoft" if scope == "os" else None)
            product = _stored_text(finding.get("product"))
            key = (finding["id"], windows_audit.publisher(vendor), windows_audit.product_key(product), scope)
            status = _stored_text(opinion.get("status"))
            grouped[key].append((finding, "probable" if status is None else status, _stored_text(opinion.get("reason"))))
    return grouped


def finding_state(rows):
    states = {status for _, status, _ in rows}
    if "confirmed" in states:
        return "confirmed"
    return "not_applicable" if states == {"not_applicable"} else "unknown"


def versions(rows):
    return ", ".join(sorted({str(item["version"]) for item, _, _ in rows
                             if item.get("version") and type(item["version"]) in (str, int)}))


def windows_changes(before, after, *, same_scope=True):
    left, right = windows_records(before), windows_records(after)
    before_provenance, after_provenance = provenance(before), provenance(after)
    first_time, second_time = (oval_compare.aware_timestamp((item or {}).get("captured_at"))
                               for item in (before_provenance, after_provenance))
    reversed_dates = first_time is not None and second_time is not None and second_time < first_time
    shared = same_snapshot(before, after)
    uncertainty = None
    if before is None or after is None:
        uncertainty = "unavailable"
    elif identity(before) != identity(after) or not identity(before)[0]:
        uncertainty = "identity"
    elif not same_scope:
        uncertainty = "scope"
    elif (not before_provenance["revisions"] or not all(before_provenance["revisions"].values())
          or before_provenance["revisions"] != after_provenance["revisions"]):
        uncertainty = "catalogs"
    for key in left.keys() | right.keys():
        older, newer = left[key], right[key]
        a, b = finding_state(older), finding_state(newer)
        states = {status for _, status, _ in (*older, *newer)}
        if not states.intersection({"confirmed", "probable", "insufficient"}):
            continue
        verdict = "inconclusive"
        reason = MANAGED_REASONS[uncertainty or "missing"]
        if uncertainty is None:
            if (reversed_dates or shared) and {a, b} == {"confirmed", "not_applicable"}:
                reason = oval_compare.REASONS["chronology" if reversed_dates else "same_snapshot"]
            elif (a, b) == ("not_applicable", "confirmed"):
                verdict, reason = "introduced", MANAGED_REASONS["facts"]
            elif (a, b) == ("confirmed", "not_applicable"):
                verdict = "resolved"
                reason = next((note for _, _, note in newer if note), MANAGED_REASONS["facts"])
            elif (a, b) == ("confirmed", "confirmed"):
                verdict, reason = "persistent", MANAGED_REASONS["same"]
            elif before.get("status") == "partial" or after.get("status") == "partial":
                reason = MANAGED_REASONS["partial"]
            else:
                reason = next((note for _, status, note in (*newer, *older)
                               if status in {"insufficient", "probable"} and note), reason)
        first = (newer or older)[0][0]
        refs = {code for item, _, _ in (*older, *newer) if isinstance(item.get("bdu_ids"), list)
                for code in item["bdu_ids"] if isinstance(code, str)}
        yield {"asset": (before or after)["asset"], "id": key[0], "title": _stored_text(first.get("product")) or "",
               "method": "БДУ / CVE", "references": sorted(refs | {key[0]}), "status": verdict, "reason": reason,
               "before_version": versions(older), "after_version": versions(newer),
               "before_provenance": before_provenance, "after_provenance": after_provenance}


def linux_changes(before, after, *, same_scope=True):
    old, new = ((row or {}).get("report", {}).get("linux_oval") or {"results": []} for row in (before, after))
    before_provenance, after_provenance = provenance(before), provenance(after)
    reason = None
    if not before or not after:
        reason = "unavailable"
    elif identity(before) != identity(after) or not identity(before)[0]:
        reason = "identity"
    elif not same_scope:
        reason = "scope"
    elif (not before_provenance["revisions"]["oval"] or
          before_provenance["revisions"]["oval"] != after_provenance["revisions"]["oval"]):
        reason = "catalogs"
    rows, _ = oval_compare.compare(old, new)
    shared = same_snapshot(before, after)
    for row in rows:
        if not any((row.get(side) or {}).get("result") == "true" for side in ("before", "after")):
            continue
        if shared and row["status"] in ("introduced", "resolved"):
            row = {**row, "status": "inconclusive", "reason": "same_snapshot"}
        yield {**row, "asset": (before or after)["asset"], "method": "OVAL",
               "status": "inconclusive" if reason else row["status"],
               "reason": MANAGED_REASONS[reason] if reason else
                   oval_compare.REASONS.get(row["reason"], MANAGED_REASONS["same" if row["status"] == "persistent" else "facts"]),
               "before_version": (row["before"] or {}).get("version"),
               "after_version": (row["after"] or {}).get("version"),
               "before_provenance": before_provenance, "after_provenance": after_provenance}
    left, right = ((row or {}).get("report", {}).get("linux_cpe") or {} for row in (before, after))
    older = {item["id"] for item in left.get("findings", ())}
    newer = {item["id"] for item in right.get("findings", ())}
    for identifier in older | newer:
        note = ("Совпадение по CPE требует проверки фактов и рекомендаций поставщика."
                if reason in (None, "catalogs") else MANAGED_REASONS[reason])
        yield {"asset": (before or after)["asset"], "id": identifier, "title": "Предварительное совпадение Linux",
               "method": "CPE", "references": [identifier], "status": "inconclusive", "reason": note,
               "before_version": left.get("cpe") if identifier in older else None,
               "after_version": right.get("cpe") if identifier in newer else None,
               "before_provenance": before_provenance, "after_provenance": after_provenance}


def inventory_states(result):
    rows = {row["asset"]: "not_processed" for row in result.get("hosts", ())}
    rows.update((row["asset"], row["status"]) for row in result.get("outcomes", ()))
    return rows


def _stored_windows_oval(snapshot):
    if snapshot and snapshot.get("platform") == "windows":
        report = snapshot["report"].get("windows_oval")
        if isinstance(report, dict):
            return report
    return {}


def _observation_stamp(report):
    # Some imports store receipt time in the legacy capture field.
    if report.get("facts_time_source", "reported") in ("reported", "agent"):
        return report.get("facts_captured_at")
    return None


def windows_oval_summary(asset, before, after, *, same_scope, quality=None):
    a, b = _stored_windows_oval(before), _stored_windows_oval(after)
    if not a and not b:
        return []
    comparable = bool(a and b and same_scope and identity(before)[0] and identity(before) == identity(after))
    if comparable:
        host = identity(before)[0]
        comparable = oval_compare.host_matches(a, host) and oval_compare.host_matches(b, host)
    rows = oval_compare.recorded_summary(a, b, comparable=comparable, quality=quality)
    if comparable and quality is not None:
        quality.record_timing(same_snapshot(before, after), _observation_stamp(before["report"]),
                              _observation_stamp(after["report"]), rows)
    return [{"asset": asset, **row} for row in rows]


def compare_managed(db, project_id, older, newer):
    first, second = (run["result"]["managed_inventory"] for run in (older, newer))
    left, right = inventory_states(first), inventory_states(second)
    same_scope = scope_key(older["payload"]) is not None and scope_key(older["payload"]) == scope_key(newer["payload"])
    complete = not any(run.get("window_closed") or run.get("checked") != run.get("scheduled") for run in (first, second))
    findings, compared_hosts = [], set()
    recorded, incomplete = [], []
    damaged = {"before": 0, "after": 0}
    quality = AnswerQuality()
    skipped = 0
    with db.cursor(name="task_comparison_snapshots") as cursor:
        cursor.itersize = 2
        cursor.execute("""
            SELECT id, project_id, operation_id, host(asset) AS asset, hostname, platform, captured_at, sha256,
                   origin_snapshot_id, report FROM managed_inventory_snapshots
            WHERE project_id = %s AND operation_id = ANY(%s) ORDER BY asset, operation_id
        """, (project_id, [older["id"], newer["id"]]))
        for asset, records in groupby(cursor, key=lambda row: row["asset"]):
            pair = {row["operation_id"]: snapshot_storage.open_snapshot(row) for row in records}
            a, b = pair.get(older["id"]), pair.get(newer["id"])
            if a:
                a["status"] = left.get(asset)
            if b:
                b["status"] = right.get(asset)
            comparable_scope = same_scope or same_snapshot(a, b)
            recorded.extend(windows_oval_summary(asset, a, b, same_scope=comparable_scope, quality=quality))
            for side, snapshot in (("before", a), ("after", b)):
                if not snapshot or snapshot.get("platform") != "windows":
                    continue
                report = snapshot["report"]
                damaged[side] += int(_damaged_audit(report))
                section = report.get("windows_oval")
                if section is not None and not isinstance(section, dict):
                    incomplete.append({"asset": asset, "side": side, "declared": None, "observed": 0,
                                       "invalid_rows": True, "invalid_section": True})
                elif issue := oval_compare.recorded_incomplete(section or {}):
                    incomplete.append({"asset": asset, "side": side, **issue})
            if a and b and a["platform"] == b["platform"]:
                compared_hosts.add(asset)
                changes = windows_changes if a["platform"] == "windows" else linux_changes
                findings.extend(changes(a, b, same_scope=comparable_scope))
            else:
                skipped += 1
                for existing, missing_before in ((a, False), (b, True)):
                    if existing:
                        changes = windows_changes if existing["platform"] == "windows" else linux_changes
                        findings.extend(changes(None, existing) if missing_before else changes(existing, None))
    order = {key: index for index, key in enumerate(("introduced", "resolved", "inconclusive", "persistent"))}
    findings.sort(key=lambda row: (order[row["status"]], address_key(row["asset"]), row["id"]))
    counts = Counter(row["status"] for row in findings)
    findings = [row for row in findings if row["status"] != "persistent"]
    addresses = left.keys() | right.keys() if same_scope and complete else left.keys() & right.keys()
    nodes = [{"asset": asset, "before": left.get(asset), "after": right.get(asset)}
             for asset in sorted(addresses, key=address_key) if left.get(asset) != right.get(asset)]
    return {"managed": True, "same_scope": same_scope, "complete": complete,
            "known": (first.get("discovered"), second.get("discovered")),
            "received": (first.get("received"), second.get("received")),
            "paired": len(compared_hosts), "compared_hosts": len(compared_hosts), "skipped": skipped,
            "coverage_shared": len(left.keys() & right.keys()),
            "node_count": len(nodes), "nodes": nodes, "oval": dict(counts),
            "windows_oval_comparison": recorded,
            **({"windows_audit_incomplete": damaged} if any(damaged.values()) else {}),
            **({"windows_oval_quality": quality.summary()} if recorded else {}),
            **({"windows_oval_incomplete": incomplete} if incomplete else {}),
            "finding_count": len(findings), "findings": findings}
