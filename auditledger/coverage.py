"""Сопоставляет имеющиеся материалы аудита с инвентаризационными данными проекта и сетевыми наблюдениями."""

import csv
import io
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Literal

from psycopg.types.json import Jsonb

from . import managed_inventory, node_sources
from .model import sha256
from .sources.base import CatalogError
from .topology import address_key


INVENTORY_LIMIT = 240 * 1024
FEED_LIMIT = 16
MAX_ROWS = 4096
InventoryKind = Literal["ad", "dhcp", "cmdb"]
KINDS = {"ad": "Active Directory", "dhcp": "DHCP", "cmdb": "CMDB"}
DEFAULTS = {"scope": "", "observation_hours": 24, "inventory_hours": 168, "audit_hours": 72, "signed_only": False}
STATUSES = {
    "denied": ("error", "Доступ запрещён"),
    "error": ("error", "Ошибка чтения"),
    "partial": ("partial", "Проверка неполная"),
    "unsigned": ("partial", "Требуется подпись"),
    "undated": ("partial", "Нет времени проверки"),
    "stale": ("partial", "Данные устарели"),
    "ready": ("unknown", "Выгрузка найдена"),
    "configured": ("unknown", "Источник настроен"),
    "seen": ("unknown", "Узел замечен"),
    "listed": ("unknown", "Узел в инвентаре"),
    "checked": ("completed", "Проверка выполнена"),
}


def parse_inventory(data):
    if not 0 < len(data) <= INVENTORY_LIMIT:
        raise CatalogError("Выберите файл CSV до 240 КиБ.")
    try:
        text = data.decode("utf-8-sig")
        if "\0" in text:
            raise CatalogError("Сохраните CSV в UTF-8.")
        header = next((line for line in text.splitlines() if line.strip()), "")
        delimiter = ";" if header.count(";") > header.count(",") else ","
        reader = csv.reader(io.StringIO(text.lstrip("\r\n")), delimiter=delimiter, strict=True)
        fields = [re.sub(r"[ _-]+", "", field.strip().lower()) for field in next(reader, [])]
        indexes = {}
        for key, names in {
            "address": ("ipaddress", "ipv4address", "ipv6address", "ip", "address"),
            "hostname": ("dnshostname", "hostname", "name"),
            "os": ("operatingsystem", "os"),
        }.items():
            for name in names:
                if name in fields:
                    if fields.count(name) != 1:
                        raise CatalogError("Заголовок CSV содержит повторяющиеся поля.")
                    indexes[key] = fields.index(name)
                    break
        if "address" not in indexes:
            raise CatalogError("В первой строке CSV укажите столбец ip, IPAddress или IPv4Address.")
        hosts, skipped = {}, 0
        for number, cells in enumerate(reader, 2):
            if number > MAX_ROWS + 1:
                raise CatalogError(f"CSV должен содержать не более {MAX_ROWS} строк данных.")
            if not cells or not any(cell.strip() for cell in cells):
                continue
            if len(cells) != len(fields):
                raise CatalogError(f"Строка {number} содержит неверное число столбцов.")
            raw = cells[indexes["address"]].strip()
            if not raw:
                skipped += 1
                continue
            try:
                ip = ip_address(raw)
                if "%" in raw or ip.is_unspecified or ip.is_multicast or ip.is_loopback:
                    raise ValueError
            except ValueError as exc:
                raise CatalogError(f"В строке {number} укажите адрес узла IPv4 или IPv6.") from exc
            item = {key: " ".join(cells[index].split())[:254] for key, index in indexes.items() if key != "address"}
            group = hosts.setdefault(str(ip), [])
            if item not in group:
                group.append(item)
        if not hosts and skipped:
            raise CatalogError("В CSV нет строк с IP. Для AD проверьте свойства IPv4Address и разрешение DNS.")
        return hosts, skipped
    except (UnicodeError, csv.Error) as exc:
        raise CatalogError("Не удалось прочитать CSV. Проверьте кодировку UTF-8, разделитель и кавычки.") from exc


def save_inventory(db, project_id, actor, kind, label, data):
    hosts, skipped = parse_inventory(data)
    # Сериализовать создание и замену лент перед проверкой лимита для каждого проекта.
    db.execute("SELECT id FROM projects WHERE id = %s FOR NO KEY UPDATE", (project_id,)).fetchone()
    previous = db.execute("""
        SELECT id FROM network_inventory_feeds WHERE project_id = %s AND kind = %s AND label = %s
    """, (project_id, kind, label)).fetchone()
    if not previous and db.execute("SELECT count(*) AS size FROM network_inventory_feeds WHERE project_id = %s",
                                   (project_id,)).fetchone()["size"] >= FEED_LIMIT:
        raise CatalogError(f"В проекте можно настроить до {FEED_LIMIT} инвентарных источников.")
    revision = db.execute("""
        INSERT INTO network_inventory_feeds(project_id, kind, label, sha256, hosts, skipped)
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (project_id, kind, label) DO UPDATE SET sha256 = EXCLUDED.sha256, hosts = EXCLUDED.hosts,
            skipped = EXCLUDED.skipped, imported_at = now()
        WHERE network_inventory_feeds.sha256 <> EXCLUDED.sha256
        RETURNING id
    """, (project_id, kind, label, sha256(data), Jsonb(hosts), skipped)).fetchone()
    if revision:
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES (%s, %s, 'network_inventory_imported', %s)
        """, (project_id, actor, revision["id"]))
    return revision["id"] if revision else previous["id"]


def valid_time(value, now):
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            return None
        stamp = stamp.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return None
    return stamp if stamp <= now + timedelta(minutes=5) else None


def latest_reports(db, project_id):
    sql = """
        SELECT DISTINCT ON (asset) id, asset, created_at, collector_evidence, kind, complete, checked_at
        FROM (
            (SELECT DISTINCT ON (asset) id, asset, created_at, collector_evidence, 'oval' AS kind,
                 ((coalesce((report->'counts'->>'true')::integer, 0)
                    + coalesce((report->'counts'->>'false')::integer, 0)
                    + coalesce((report->'counts'->>'not applicable')::integer, 0) > 0
                   OR coalesce(jsonb_array_length(report->'policy_results'), 0) > 0)
                  AND NOT (report->'counts' ?| ARRAY['unknown', 'error', 'not evaluated', 'unclassified'])
                  AND NOT EXISTS (
                    SELECT 1 FROM jsonb_array_elements(coalesce(report->'policy_results', '[]')) AS policy
                    WHERE policy->>'result' IN ('unknown', 'error', 'not evaluated')
                  )) AS complete,
                 CASE WHEN report->'evaluation' ? 'facts_sha256' THEN report->'evaluation'->>'facts_at'
                      ELSE report->>'completed_at' END AS checked_at
             FROM oval_reports WHERE project_id = %s ORDER BY asset, created_at DESC, id DESC)
            UNION ALL
            (SELECT DISTINCT ON (asset) id, asset, created_at, collector_evidence, 'inventory' AS kind,
                 (inventory->>'completeness' = 'complete'
                  AND results <> '[]'::jsonb
                  AND NOT results @> '[{"status":"unknown"}]'::jsonb) AS complete,
                 inventory->>'captured_at' AS checked_at
             FROM applicability_reports WHERE project_id = %s AND inventory->>'method' <> 'synthetic'
             ORDER BY asset, created_at DESC, id DESC)
        ) reports ORDER BY asset, created_at DESC, id DESC
    """
    return {row["asset"]: row for row in db.execute(sql, (project_id, project_id)).fetchall()}


def latest_observations(db, project_id):
    observations = defaultdict(dict)
    rows = db.execute("""
        SELECT DISTINCT ON (source, address) source, address, created_at
        FROM network_observations
        CROSS JOIN LATERAL (
            SELECT jsonb_array_elements_text(host->'addresses') AS address
            FROM jsonb_array_elements(CASE WHEN source = 'nmap' THEN summary->'hosts' END) AS hosts(host)
            UNION ALL
            SELECT host->>'address'
            FROM jsonb_array_elements(CASE WHEN source = 'osquery' THEN summary->'hosts' END) AS hosts(host)
            UNION ALL
            SELECT jsonb_array_elements_text(CASE WHEN source IN ('wireshark-ipv4','wireshark-ipv6','zeek-conn')
                                             THEN summary->'nodes' END)
        ) AS nodes(address)
        WHERE project_id = %s AND address IS NOT NULL
        ORDER BY source, address, created_at DESC, id DESC
    """, (project_id,)).fetchall()
    for row in rows:
        observations[row["address"]][row["source"]] = {"at": row["created_at"].astimezone(timezone.utc).isoformat()}
    for row in managed_inventory.latest_hosts(db, project_id):
        observations[row["address"]]["managed-inventory"] = {"at": row["captured_at"].astimezone(timezone.utc).isoformat()}
    return observations


def evaluate(settings, observations, feeds, sources, attempts, reports, *, now):
    bounds = node_sources.range_bounds(settings["scope"]) if settings["scope"] else None
    observation_cutoff = now - timedelta(hours=settings["observation_hours"])
    inventory_cutoff = now - timedelta(hours=settings["inventory_hours"])
    audit_cutoff = now - timedelta(hours=settings["audit_hours"])
    registry = defaultdict(list)
    for feed in feeds:
        for asset, hosts in feed["hosts"].items():
            registry[asset].append({"kind": feed["kind"], "name": feed["label"], "hosts": hosts,
                                    "at": feed["imported_at"], "fresh": feed["imported_at"] >= inventory_cutoff})
    configured = defaultdict(list)
    current_ids = {item.id for item in sources}
    for source in sources:
        configured[source.asset].append({"name": source.name, "signed": bool(source.collector_keys),
                                         "found": source.collection_id is not None})
    errors = defaultdict(list)
    for row in attempts:
        if row["status"] >= 400:
            report = reports.get(row["asset"])
            errors[row["asset"]].append({**row, "active": row["source_key"] in current_ids
                                                       and row["attempted_at"] >= audit_cutoff
                                                       and (not report or row["attempted_at"] >= report["created_at"])})
    addresses = observations.keys() | registry.keys() | configured.keys() | errors.keys() | reports.keys()
    known = [asset for asset in addresses if (node_sources.in_range(asset, bounds) if bounds else is_address(asset))]
    rows = []
    for asset in known:
        seen = [{"kind": kind, "at": item["at"], "fresh": stamp is not None and stamp >= observation_cutoff}
                for kind, item in observations.get(asset, {}).items() if (stamp := valid_time(item["at"], now)) is not None]
        report = reports.get(asset)
        checked_at = valid_time(report["checked_at"], now) if report else None
        failures = errors.get(asset, [])
        active_errors = [item for item in failures if item["active"]]
        if active_errors:
            status = "denied" if any(item["status"] == 403 for item in active_errors) else "error"
        elif report:
            if settings["signed_only"] and not report["collector_evidence"]:
                status = "unsigned"
            elif checked_at is None:
                status = "undated"
            elif checked_at < audit_cutoff:
                status = "stale"
            else:
                status = "checked" if report["complete"] else "partial"
        elif any(item["found"] for item in configured[asset]):
            status = "ready"
        elif configured[asset]:
            status = "configured"
        elif any(item["fresh"] for item in seen):
            status = "seen"
        elif any(item["fresh"] for item in registry[asset]):
            status = "listed"
        else:
            status = "stale"
        rows.append({"asset": asset, "status": status, "seen": seen, "registry": registry[asset],
                     "sources": configured[asset], "report": report, "checked_at": checked_at, "errors": failures})
    order = {key: index for index, key in enumerate(STATUSES)}
    rows.sort(key=lambda row: (order[row["status"]], address_key(row["asset"])))
    size = int(bounds[1]) - int(bounds[0]) + 1 if bounds else None
    return rows, Counter(row["status"] for row in rows), size


def is_address(value):
    try:
        ip_address(value)
    except ValueError:
        return False
    return "%" not in value
