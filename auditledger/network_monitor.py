"""Сравнивает утверждённый эталон с загруженными сетевыми наблюдениями."""

from collections import Counter

from .topology import address_key


STATUSES = {
    "changed": ("error", "Изменилась идентификация"),
    "new": ("unknown", "Вне эталона"),
    "missing": ("skipped", "Нет в текущих данных"),
    "known": ("completed", "В эталоне"),
    "unreviewed": ("skipped", "Требуется эталон"),
}
IDENTIFIERS = {"name": "Имя узла", "mac": "MAC-адрес", "role": "Тип устройства"}


def inventory(reports):
    nodes = {}
    for report in reports:
        source = report["source"]
        summary = report["summary"]
        default_evidence = {"id": str(report["id"]) if report["id"] is not None else "", "at": report["created_at"].isoformat()}
        if source == "nmap":
            hosts = ((address, host, [item["role"] for item in host.get("device_roles", [])])
                     for host in summary["hosts"] for address in host["addresses"])
        elif source in ("osquery", "managed-inventory"):
            hosts = ((host["address"], host, host["roles"]) for host in summary["hosts"])
        else:
            hosts = ((address, {}, []) for address in summary["nodes"])
        for address, host, roles in hosts:
            evidence = nodes.setdefault(address, {}).setdefault(source, {
                **host.get("monitor_evidence", default_evidence), "identity": {},
            })
            identity = evidence["identity"]
            for kind, value in [*host.get("identities", []), *(("role", role) for role in roles)]:
                identity.setdefault(kind, set()).add(value)
    for sources in nodes.values():
        for evidence in sources.values():
            evidence["identity"] = {kind: sorted(values) for kind, values in evidence["identity"].items()}
    return nodes


def changes(previous, current):
    return [
        {"source": source, "field": kind, "before": values, "after": current[source]["identity"][kind]}
        for source in sorted(previous.keys() & current.keys())
        for kind, values in previous[source]["identity"].items()
        if kind in current[source]["identity"] and set(values).isdisjoint(current[source]["identity"][kind])
    ]


def compare(reference, current):
    previous = reference or {}
    rows = []
    for address in sorted(previous.keys() | current.keys(), key=address_key):
        before = previous.get(address, {})
        after = current.get(address, {})
        differences = changes(before, after)
        if reference is None:
            status = "unreviewed"
        elif not before:
            status = "new"
        elif not after:
            status = "missing"
        else:
            status = "changed" if differences else "known"
        rows.append({"address": address, "before": before, "after": after, "status": status,
                     "changes": differences})
    order = {key: index for index, key in enumerate(STATUSES)}
    rows.sort(key=lambda row: order[row["status"]])
    return rows, Counter(row["status"] for row in rows)


def violations(report):
    if report is None:
        return []
    return [{"name": rule["name"], "count": item["count"], "samples": item["samples"]}
            for rule, item in zip(report["policy"]["rules"], report["results"]["outcomes"])
            if item["status"] == "violation"]
