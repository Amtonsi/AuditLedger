"""Нормализует имена из подписанных экспортов и сопоставляет их с уже обнаруженными узлами."""

import re
from ipaddress import ip_address


DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def dns_name(value):
    value = value.strip().lower().removesuffix(".") if isinstance(value, str) else ""
    if not value or len(value) > 253:
        return ""
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    if len(value) > 253 or not all(DNS_LABEL.fullmatch(label) for label in value.split(".")):
        return ""
    try:
        ip_address(value)
    except ValueError:
        return value
    return ""


def netbios_name(value):
    value = value.strip().upper() if isinstance(value, str) else ""
    return value if 0 < len(value) <= 15 and all(char.isalnum() or char in "-_" for char in value) else ""


def snapshot_names(document, hostname):
    return {"dns_name": dns_name(document.get("dns_name")),
            "netbios_name": netbios_name(document.get("netbios_name")) or netbios_name(hostname)}


def matches(observed, snapshot):
    names = {dns_name(name) or netbios_name(name).lower() for name in observed}
    names.discard("")
    if not names:
        return True
    dns = snapshot["dns_name"]
    full = {name for name in names if "." in name}
    # Точное несовпадение DNS-суффиксов может указывать на переназначенный адрес.
    # Возвращаться к короткому имени узла, только если у одной стороны нет полного DNS-имени.
    if full and "." in dns:
        return dns in full
    labels = {name.split(".", 1)[0] for name in names}
    short = snapshot["netbios_name"]
    supplied = {dns.split(".", 1)[0], dns_name(short) or short.lower()} - {""}
    return bool(labels & supplied)


def enrich(db, project, nodes):
    """Связывает последний отчёт папки с узлом по проекту, адресу и совместимым именам."""
    if not nodes:
        return
    rows = db.execute("""
        SELECT DISTINCT ON (asset) id, host(asset) AS address, hostname, device_role, dns_name, netbios_name
        FROM managed_inventory_snapshots
        WHERE project_id = %s AND transport = 'offline' AND origin_snapshot_id IS NULL
        ORDER BY asset, captured_at DESC, id DESC
    """, (project,)).fetchall()
    by_address = {entry["address"]: entry for entry in rows}
    for node in nodes:
        snapshot = by_address.get(node["address"])
        if not snapshot or node["collector"] or not node["seen_on_network"]:
            continue
        names = snapshot_names(snapshot, snapshot["hostname"])
        observed = [name for name in node["names"] if name != node["address"]]
        if not matches(observed, names):
            node["snapshot_name_conflict"] = names
            continue
        known_dns = next((name for value in observed if "." in (name := dns_name(value))), "")
        node["folder_inventory"] = {
            "id": snapshot["id"],
            "dns_name": known_dns or names["dns_name"], "netbios_name": names["netbios_name"],
            "dns_from_folder": bool(names["dns_name"] and not known_dns),
        }
        if node["role_selection"] == "missing" and snapshot["device_role"] in ("workstation", "server"):
            node["role"] = snapshot["device_role"]
            node["role_selection"] = "automatic"
            node["evidence"].append({"source": "folder-snapshot", "role": node["role"]})
        if not node["names"]:
            if hostname := names["netbios_name"] or names["dns_name"]:
                node["names"].append(hostname)
