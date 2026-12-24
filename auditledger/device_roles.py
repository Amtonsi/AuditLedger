"""Роли устройств, определяемые по структурированным материалам или назначаемые оператором."""

import re


LABELS = {
    "workstation": "ПК",
    "server": "Сервер",
    "switch": "Коммутатор",
    "firewall": "Межсетевой экран",
    "unknown": "Не определён",
}
NMAP_TYPES = {"switch": "switch", "firewall": "firewall", "proxy server": "server",
              "terminal server": "server", "server": "server"}
WINDOWS_CLIENT = re.compile(r"\bwindows (?:7|8(?:\.1)?|10|11|vista|xp)\b", re.IGNORECASE)
WINDOWS_SERVER = re.compile(r"\bwindows server\b|\bwindows \d{4} server\b", re.IGNORECASE)


def windows_roles(name):
    return ({role for pattern, role in ((WINDOWS_CLIENT, "workstation"), (WINDOWS_SERVER, "server"))
             if pattern.search(name)})


def nmap_roles(host):
    evidence = {}
    for match in host.findall("os/osmatch"):
        for category in match.findall("osclass"):
            accuracy = category.get("accuracy", "")
            if not re.fullmatch(r"[0-9]{1,3}", accuracy) or not 90 <= int(accuracy) <= 100:
                continue
            kind = category.get("type", "").casefold()
            roles = set()
            if kind in NMAP_TYPES:
                roles.add(NMAP_TYPES[kind])
            elif kind == "general purpose" and category.get("osfamily", "").casefold() == "windows":
                roles = windows_roles(match.get("name", ""))
            for role in roles:
                evidence[role] = max(evidence.get(role, 0), int(accuracy))
    return [{"role": role, "accuracy": accuracy} for role, accuracy in sorted(evidence.items())]


def osquery_roles(platform, name):
    if platform.casefold() == "windows":
        return sorted(windows_roles(name))
    if re.match(r"^(?:Ubuntu|Fedora) Server\b", name, re.IGNORECASE):
        return ["server"]
    if re.match(r"^(?:Ubuntu Desktop|Fedora Workstation|Linux Mint)\b", name, re.IGNORECASE):
        return ["workstation"]
    return []


def select_role(evidence, manual):
    roles = {item["role"] for item in evidence}
    if manual is not None:
        return manual, "manual"
    if len(roles) == 1:
        return next(iter(roles)), "automatic"
    return "unknown", "conflict" if roles else "missing"