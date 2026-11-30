"""Discover managed DNS identities and inventory them within a project's authorized range."""

import json
import os
import re
import socket
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Literal
from uuid import UUID

from psycopg import Error
from psycopg.types.json import Jsonb
from pydantic import Field, StringConstraints, ValidationError, model_validator

from . import auth, linux_cpe, managed_collectors, managed_linux_oval, managed_services, node_sources, snapshot_storage, windows_audit
from . import file_inventory
from .db import connect
from .model import StrictModel, canonical, sha256
from .sources.base import CatalogError, json_document


MAX_ADDRESSES = 1024
MAX_SOFTWARE = 12_000
DNS_TIMEOUT = 75
LABELS = {
    "complete": "Собрано", "partial": "Собрано частично", "unavailable": "Служба недоступна",
    "denied": "Доступ отклонён", "untrusted": "Подлинность узла не подтверждена",
    "timeout": "Истекло время сбора", "failed": "Ошибка сбора",
}
WINDOWS_SOURCES = {
    "registry": "Общесистемный реестр",
    "user_registry": "Реестр пользователей",
    "msi": "Windows Installer",
    "appx": "AppX/MSIX",
    "services": "Службы Windows",
    "files": "Поиск по файлам",
}
SOFTWARE_COVERAGE_LABELS = {
    "complete": "Собрано", "partial": "Частично", "unavailable": "Недоступно",
    "not_configured": "Не настроено",
}
WINDOWS_SOFTWARE_GROUPS = {
    "application": "Установленные программы",
    "appx": "Пакеты AppX/MSIX",
    "framework": "Зависимости AppX/MSIX",
    "service": "Службы Windows",
    "file": "ПО, найденное по файлам",
}
GROUP_ID = Annotated[str, StringConstraints(pattern=node_sources.SOURCE_ID_PATTERN)]
Account = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,79}$")]
WindowsPath = Annotated[str, StringConstraints(min_length=4, max_length=235)]
HOST_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
Platform = Literal["windows", "linux"]


class HostProfile(StrictModel):
    username: Account
    dns_suffixes: list[str] = Field(min_length=1, max_length=12)
    transport: Literal["ssh", "winrm"]
    identity_file: node_sources.LocalPath | None = None
    known_hosts: node_sources.LocalPath | None = None
    password_file: node_sources.LocalPath | None = None
    file_roots: list[WindowsPath] = Field(default_factory=list, max_length=6)
    all_local_disks: bool = False

    @model_validator(mode="after")
    def validate_trust(self):
        if self.all_local_disks and self.file_roots:
            raise ValueError("Select all fixed drives or explicit Windows directories")
        self.dns_suffixes = [name.rstrip(".").lower() for name in self.dns_suffixes]
        if any(len(name) > 253 or not HOST_NAME.fullmatch(name) for name in self.dns_suffixes):
            raise ValueError("Expected DNS suffixes")
        if self.transport == "ssh":
            if not self.identity_file or not self.known_hosts or self.password_file:
                raise ValueError("SSH key and host keys are required")
            if any(char in self.known_hosts for char in ('"', '%')):
                raise ValueError("Unsupported SSH trust file name")
        elif not self.password_file or self.identity_file or self.known_hosts:
            raise ValueError("WinRM requires a password file")
        if any(not Path(path).is_absolute() for path in (self.identity_file, self.known_hosts, self.password_file) if path):
            raise ValueError("Expected absolute credential paths")
        roots = {}
        for root in self.file_roots:
            root = root.rstrip("\\")
            drive, _, directory = root.partition("\\")
            if not re.fullmatch(r"[A-Za-z]:", drive) or not directory or any(
                not part or part[-1] in ". " or re.search(r'[<>:"/|?*\x00-\x1f\x7f]', part)
                or re.match(r"(?i)^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)", part)
                for part in directory.split("\\")
            ):
                raise ValueError("Expected absolute local Windows directories in file_roots")
            roots.setdefault(root.casefold(), root)
        self.file_roots = list(roots.values())
        return self

    def covers(self, name):
        return any(name.endswith("." + suffix) for suffix in self.dns_suffixes)


class Group(StrictModel):
    id: GROUP_ID
    project_id: UUID
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100,
                                           pattern=r"^[^\x00-\x1f\x7f]+$")]
    networks: list[str] = Field(min_length=1, max_length=24)
    windows: HostProfile | None = None
    linux: HostProfile | None = None
    vmware_leases: node_sources.LocalPath | None = None
    directory: managed_services.Directory | None = None
    services: list[managed_services.Service] = Field(default_factory=list, max_length=32)
    linux_oval: list[managed_linux_oval.Profile] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def validate_networks(self):
        networks = tuple(ip_network(value, strict=True) for value in self.networks)
        if any(not any(service.asset in network for network in networks) for service in self.services):
            raise ValueError("Service addresses must belong to the group networks")
        if self.directory and self.vmware_leases:
            raise ValueError("Choose one directory or VMware source")
        selectors = {(profile.distribution_id, profile.distribution_version, profile.manager) for profile in self.linux_oval}
        if len(selectors) != len(self.linux_oval) or (self.linux_oval and not self.linux):
            raise ValueError("Linux OVAL requires one profile per installed distribution and package manager")
        if not (self.windows or self.linux or self.services) or (self.linux and self.linux.transport != "ssh"):
            raise ValueError("Expected identity profiles or configured services")
        if self.directory and not (self.windows or self.linux):
            raise ValueError("Directory discovery requires a node identity profile")
        if self.linux and (self.linux.file_roots or self.linux.all_local_disks):
            raise ValueError("File inventory settings are only available for Windows")
        if self.vmware_leases:
            profiles = self.profiles("any")
            if (not Path(self.vmware_leases).is_absolute() or len(profiles) != 1
                    or next(iter(profiles.values())).transport != "ssh"):
                raise ValueError("VMware lease discovery requires an absolute file and one SSH platform")
        if self.windows and self.linux and self.windows.transport == "ssh":
            for win in self.windows.dns_suffixes:
                for linux in self.linux.dns_suffixes:
                    if win == linux or win.endswith("." + linux) or linux.endswith("." + win):
                        raise ValueError("Windows and Linux SSH profiles must use distinct DNS suffixes")
        return self

    def profiles(self, platform):
        return {name: profile for name, profile in (("windows", self.windows), ("linux", self.linux))
                if profile and platform in ("any", name)}


class Manifest(StrictModel):
    groups: list[Group] = Field(max_length=64)


def groups_for(project):
    name = os.getenv("AUDIT_MANAGED_INVENTORY_FILE")
    if not name:
        return {}
    try:
        path = Path(name)
        if not path.is_absolute():
            raise ValueError("Expected absolute path")
        with path.open("rb") as stream:
            raw = stream.read(node_sources.MAX_CONFIG + 1)
        if not 0 < len(raw) <= node_sources.MAX_CONFIG:
            raise ValueError("Invalid file size")
        data = raw.decode("utf-8-sig")
        json_document(data)
        groups = Manifest.model_validate_json(data).groups
        if len({(group.project_id, group.id) for group in groups}) != len(groups):
            raise ValueError("Duplicate project inventory group")
    except (OSError, ValueError) as exc:
        raise CatalogError("Настройки сетевой инвентаризации недоступны или неверны.") from exc
    return {group.id: group for group in groups if group.project_id == project}


def validate_scope(group, scope, platform):
    if not scope:
        raise CatalogError("Для сетевой инвентаризации укажите IP, подсеть или диапазон.")
    first, last = node_sources.range_bounds(scope)
    if not any(first in network and last in network for network in map(ip_network, group.networks)):
        raise CatalogError("Диапазон должен входить в одну из сетей, разрешённых для выбранной группы.")
    if int(last) - int(first) + 1 > MAX_ADDRESSES:
        raise CatalogError(f"Один запуск охватывает до {MAX_ADDRESSES} адресов. Разделите диапазон на части.")
    if not group.profiles(platform) and not (platform == "any" and group.services):
        raise CatalogError("Для выбранной платформы в группе требуется учётная запись.")
    if group.vmware_leases and first.version != 4:
        raise CatalogError("Для DHCP VMware укажите диапазон IPv4.")
    return first, last


def group_fingerprint(group):
    data = group.model_dump(mode="json")
    for key in ("directory", "services", "linux_oval"):
        if not data[key]:
            del data[key]
    return sha256(canonical(data))


def dns_lookup(asset, suffixes):
    try:
        hostname = socket.gethostbyaddr(asset)[0].rstrip(".").lower()
        if len(hostname) > 253 or not HOST_NAME.fullmatch(hostname) or not any(
            hostname.endswith("." + suffix) for suffix in suffixes
        ):
            return asset, None
        records = socket.getaddrinfo(hostname + ".", None, type=socket.SOCK_STREAM)
        addresses = sorted({str(ip_address(record[4][0])) for record in records})
        if asset in addresses:
            return asset, {"asset": asset, "hostname": hostname, "addresses": addresses}
    except (OSError, ValueError):
        pass
    return asset, None


def dns_child():
    inputs = json.load(sys.stdin)
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [pool.submit(dns_lookup, address, inputs["suffixes"]) for address in inputs["addresses"]]
        for future in as_completed(futures):
            print(json.dumps(future.result()), flush=True)


def discover(first, last, profiles):
    address_type = type(first)
    addresses = [str(address_type(number)) for number in range(int(first), int(last) + 1)
                 if not (ip := address_type(number)).is_multicast and not ip.is_unspecified and not ip.is_link_local]
    inputs = {"addresses": addresses, "suffixes": sorted({name for profile in profiles.values()
                                                         for name in profile.dns_suffixes})}
    try:
        proc = subprocess.run([sys.executable, "-m", "auditledger.managed_inventory"], input=canonical(inputs),
                              capture_output=True, timeout=DNS_TIMEOUT,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False)
        if proc.returncode:
            raise CatalogError("Служба DNS-обнаружения завершилась с ошибкой.")
        output = proc.stdout
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"").rpartition(b"\n")[0]
    rows = [json.loads(line) for line in output.splitlines()]
    candidates = sorted((entry for _, entry in rows if entry), key=lambda entry: ip_address(entry["asset"]))
    return {"range_size": int(last) - int(first) + 1, "checked": len(rows), "scheduled": len(addresses),
            "hosts": candidates}


def discover_vmware(path, first, last, profile, *, now=None):
    """Read only active IPv4 leases to nominate candidates for verified SSH."""
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(16 * 1024**2 + 1)
    except OSError as exc:
        raise CatalogError("Файл DHCP-аренд VMware недоступен.") from exc
    if len(raw) > 16 * 1024**2:
        raise CatalogError("Файл DHCP-аренд VMware превышает 16 МиБ.")
    now = now or datetime.now(timezone.utc)
    hosts = {}
    for lease in re.finditer(r"(?m)^lease\s+([0-9.]+)\s*\{([^{}]*)\}", raw.decode("ascii", "replace")):
        try:
            address = ip_address(lease[1])
        except ValueError:
            continue
        if not first <= address <= last:
            continue
        asset = str(address)
        hosts.pop(asset, None)
        data = lease[2]
        name = re.search(r'(?m)^\s*client-hostname\s+"([a-zA-Z0-9.-]+)";', data)
        if not name or re.search(r"(?m)^\s*binding state (?!active;)", data):
            continue
        times = dict(re.findall(r"(?m)^\s*(starts|ends)\s+[0-6]\s+(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2});", data))
        try:
            start, end = (datetime.strptime(times[k], "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
                          for k in ("starts", "ends"))
        except (KeyError, ValueError):
            continue
        hostname = name[1].lower()
        if "." not in hostname:
            hostname += "." + profile.dns_suffixes[0]
        if start <= now < end and HOST_NAME.fullmatch(hostname) and profile.covers(hostname):
            hosts[asset] = {"asset": asset, "hostname": hostname, "addresses": [asset]}
    size = int(last) - int(first) + 1
    return {"range_size": size, "checked": size, "scheduled": size,
            "hosts": sorted(hosts.values(), key=lambda entry: ip_address(entry["asset"]))}


def text(value, limit=320):
    if not isinstance(value, str):
        return ""
    return "".join(char if char.isprintable() else " " for char in value).strip()[:limit]


def windows_coverage(raw):
    if not isinstance(raw, dict):
        raw = {}
    coverage = {}
    for source in WINDOWS_SOURCES:
        item = raw.get(source)
        if not isinstance(item, dict):
            item = {}
        status = item.get("status")
        if not isinstance(status, str) or status not in SOFTWARE_COVERAGE_LABELS:
            status = "unavailable"
        if status == "not_configured" and source != "files":
            status = "unavailable"
        section = {"status": status, "records": 0}
        for field in ("records", "errors", "profiles", "profiles_unloaded"):
            value = item.get(field)
            if type(value) is int and 0 <= value <= MAX_SOFTWARE:
                section[field] = value
        if item.get("limited") is True:
            section["limited"] = True
        if source == "files" and isinstance(item.get("roots"), list):
            section["roots"] = [path for value in item["roots"][:26] if (path := text(value, 235))]
            if item.get("all_local_disks") is True:
                section["all_local_disks"] = True
                for field in ("files_seen", "directories_seen", "binaries_seen", "reparse_skipped"):
                    count = item.get(field)
                    if type(count) is int and count >= 0:
                        section[field] = count
        coverage[source] = section
    return coverage


def windows_software(rows, with_sources):
    software = []
    by_identity = {}
    for item in rows:
        if not isinstance(item, dict) or not (name := text(item.get("name"))):
            continue
        row = {"name": name, "version": text(item.get("version"), 160), "vendor": text(item.get("vendor"))}
        if not with_sources:
            software.append(row)
            continue
        source = item.get("source")
        if not isinstance(source, str) or source not in WINDOWS_SOURCES:
            continue
        reference = text(item.get("reference"), 384)
        evidence = {"source": source, "reference": reference}
        architecture = text(item.get("architecture"), 12).lower()
        if source in ("appx", "files") and architecture in windows_audit.APPLICATION_ARCHITECTURES:
            evidence["architecture"] = architecture
        if scope := text(item.get("scope"), 192):
            evidence["scope"] = scope
        if source == "appx" and type(item.get("registrations")) is int and item["registrations"] > 0:
            evidence["registrations"] = item["registrations"]
        kind = "application"
        if source == "appx":
            kind = "framework" if item.get("framework") is True else "appx"
        elif source == "services":
            kind = "service"
        elif source == "files":
            kind = "file"
        identity = (kind, name.casefold(), row["version"].casefold(), row["vendor"].casefold())
        if kind in ("appx", "framework", "service"):
            identity += (reference.casefold(),)
        existing = by_identity.get(identity)
        if existing is None:
            row.update(kind=kind, evidence=[evidence])
            by_identity[identity] = row
            software.append(row)
        elif evidence not in existing["evidence"]:
            existing["evidence"].append(evidence)
    return software


def windows_report(raw, *, file_walk_scope=None, file_walk_previous=None):
    data = json_document(raw)
    if not isinstance(data, dict) or data.get("platform") != "windows" or not text(data.get("os")):
        raise CatalogError("Ответ Windows не содержит идентификацию ОС.")
    report = {field: text(data.get(field)) for field in ("host", "os", "release", "build", "architecture", "manager")}
    if data.get("os_source") in ("cim", "wmi", "registry"):
        report["os_source"] = data["os_source"]
    report["role"] = data.get("role") if data.get("role") in ("workstation", "server") else "unknown"
    for field, maximum in (("product_type", 3), ("service_pack", 3), ("revision", 2**32 - 1)):
        value = data.get(field)
        if type(value) is int and 0 <= value <= maximum:
            report[field] = value
    if installation_type := text(data.get("installation_type"), 64):
        report["installation_type"] = installation_type
    if display_version := text(data.get("display_version"), 32):
        report["display_version"] = display_version
    report["warnings"] = [warning for warning in data.get("warnings", [])
                          if warning in ("software_unavailable", "updates_unavailable")]
    updates = sorted({value for item in data.get("updates", []) if (value := text(item, 80))})
    if len(updates) > 4096:
        report["warnings"].append("updates_truncated")
    report["updates"] = updates[:4096]
    with_sources = "software_coverage" in data
    report["software"] = windows_software(data.get("software", []), with_sources)
    if with_sources:
        report["software_coverage"] = windows_coverage(data["software_coverage"])
        if file_walk_scope is not None:
            file_inventory.apply_pass(report, data.get("file_walk_progress"), file_walk_previous, file_walk_scope)
        if any(item["status"] in ("partial", "unavailable") for item in report["software_coverage"].values()):
            report["warnings"].append("windows_software_incomplete")
    return report


def linux_report(raw):
    report = {"host": "", "os": "", "release": "", "build": "", "architecture": "", "manager": "",
              "role": "unknown", "warnings": [], "software": [], "updates": []}
    for row in raw.decode("utf-8", errors="replace").splitlines():
        fields = row.split("\t")
        if fields[0] == "pkg" and len(fields) == 4:
            name, version, architecture = map(text, fields[1:])
            if name:
                report["software"].append({"name": name, "version": version, "architecture": architecture})
        elif fields[0] == "release_fact" and len(fields) == 3 and fields[1] in managed_linux_oval.RELEASE_PATTERNS:
            report.setdefault("release_facts", {}).setdefault(fields[1], []).append(fields[2][:512])
        elif len(fields) == 2:
            key, value = fields
            if key in ("host", "os", "release", "architecture", "manager"):
                report[key] = text(value)
            elif key == "PRETTY_NAME":
                report["distribution"] = text(value.strip("\"'"))
            elif key == "VERSION_ID":
                report["distribution_version"] = text(value.strip("\"'"))
                report.setdefault("release_facts", {}).setdefault("/etc/os-release", []).append("VERSION_ID=" + value[:512])
            elif key == "ID":
                report["distribution_id"] = text(value.strip("\"'")).lower()
            elif key == "CPE_NAME" and (cpe := linux_cpe.normalize(value)):
                report["cpe"] = cpe
            elif key == "NAME":
                report.setdefault("release_facts", {}).setdefault("/etc/os-release", []).append("NAME=" + value[:512])
            elif key == "warning" and value == "software_unavailable":
                report["warnings"].append(value)
    if report["os"] != "Linux" or not report["host"]:
        raise CatalogError("Ответ SSH не содержит идентификацию Linux.")
    if not report["manager"] and "software_unavailable" not in report["warnings"]:
        report["warnings"].append("software_unavailable")
    return report


def collect_host(candidate, profiles, networks, linux_profiles=(), *, file_walk_scope=None, file_walk_previous=None):
    matched = {name: profile for name, profile in profiles.items() if profile.covers(candidate["hostname"])}
    outcome = {"asset": candidate["asset"], "hostname": candidate["hostname"], "status": "unavailable"}
    for platform, profile in matched.items():
        outcome.update(platform=platform, transport=profile.transport)
        target = candidate
        if platform == "windows" and not profile.file_roots and file_walk_scope is not None:
            cursor = file_walk_previous["file_walk"]["cursor"] if file_walk_previous else {}
            target = {**candidate, "file_walk_cursor": cursor}
        try:
            if profile.transport == "winrm":
                if any(not any(ip_address(value) in network for network in networks)
                       for value in candidate["addresses"]):
                    return {**outcome, "status": "untrusted"}, None, profile
                status, raw = managed_collectors.read_winrm(profile, target)
            else:
                status, raw = managed_collectors.read_ssh(profile, target, platform)
            outcome["status"] = status
            if status == "unavailable":
                continue
            if raw is None:
                return outcome, None, profile
            report = (windows_report(raw, file_walk_scope=file_walk_scope, file_walk_previous=file_walk_previous)
                      if platform == "windows" else linux_report(raw))
            if platform == "windows" and "software_coverage" in report:
                report["audit"] = windows_audit.collect(profile, candidate, report["host"])
                if any(item["status"] != "collected" for item in report["audit"]["sections"].values()):
                    report["warnings"].append("windows_audit_incomplete")
            if len(report["software"]) > MAX_SOFTWARE:
                report["software"] = report["software"][:MAX_SOFTWARE]
                report["warnings"].append("software_truncated")
                if "file_walk" in report:
                    files = report["software_coverage"]["files"]
                    files.update(status="partial", limited=True, records_limited=True,
                                 records=sum(len(row["evidence"]) for row in report["software"] if row["kind"] == "file"))
            if platform == "linux" and linux_profiles:
                from .maintenance import root

                rule_set = next((rule for rule in linux_profiles if (
                    rule.distribution_id, rule.distribution_version, rule.manager) == (
                    report.get("distribution_id"), report.get("distribution_version"), report["manager"])), None)
                if rule_set is None:
                    report["warnings"].append("linux_oval_no_profile")
                else:
                    try:
                        report["linux_oval"] = managed_linux_oval.evaluate(report, rule_set, root())
                        counts = report["linux_oval"]["counts"]
                        if any(counts.get(status, 0) for status in ("unknown", "error", "not evaluated")):
                            report["warnings"].append("linux_oval_incomplete")
                    except (CatalogError, node_sources.SourceError, OSError):
                        report["warnings"].append("linux_oval_unavailable")
            outcome["status"] = "partial" if report["warnings"] else "complete"
            return outcome, report, profile
        except subprocess.TimeoutExpired:
            return {**outcome, "status": "timeout"}, None, profile
        except CatalogError as exc:
            return {**outcome, "status": "failed", "detail": str(exc)}, None, profile
        except (UnicodeError, TypeError, ValueError, OSError):
            return {**outcome, "status": "failed"}, None, profile
    return outcome, None, None


def check_job(db, operation, actor, *, hold=False):
    auth.access(db, actor, operation["project_id"], ("administrator",))
    query = """
        SELECT audit_task_window_open(payload->'window_policy', clock_timestamp()) AS window_open
        FROM server_operations WHERE project_id = %s AND id = %s AND status = 'running'
    """
    running = db.execute(query + (" FOR SHARE" if hold else ""),
                         (operation["project_id"], operation["id"])).fetchone()
    if running is None:
        raise CatalogError("Запуск сетевой инвентаризации уже завершён.")
    return running["window_open"]


def assess_windows(db, report, revisions, records, bdu_cards, topology=None):
    from . import bdu_assessment, windows_legacy_oval

    assessed_bdu = bdu_assessment.evaluate(report, bdu_cards)
    review = []
    matches = windows_audit.evaluate_catalog(report, records, review=review)
    files = windows_audit.section_value(report["audit"]["sections"], "system_files").get("files", [])
    oval_report, oval_matches = windows_legacy_oval.evaluate(report, files)
    if oval_report:
        report["audit"]["legacy_oval"] = oval_report
        windows_legacy_oval.merge_findings(matches, oval_matches)
    available = {(windows_audit.product_key(product.get("product")), windows_audit.publisher(product.get("vendor")))
                 for row in records for container in row["containers"] if container["origin"] == "cna"
                 for product in container["data"].get("affected", [])}
    available.update(key for card in bdu_cards for key, _ in bdu_assessment.product_fields(card))
    try:
        with db.transaction():
            aliases = windows_audit.aliases(db, revisions, {item["id"] for item in matches})
    except Error:
        aliases = {}
        report["warnings"].append("windows_bdu_unavailable")
    represented = set()
    for item in matches:
        references = aliases.get(item["id"], [])
        qualified, rejected = bdu_assessment.qualify(references, item, assessed_bdu)
        item["bdu_basis"] = dict(qualified)
        item["bdu_ids"] = [identifier for identifier, _ in qualified]
        item["bdu_rejected"] = rejected
        item["source"] = "bdu" if qualified else "cve"
        key = (bdu_assessment.product(item["product"]), bdu_assessment.publisher(item["vendor"]),
               windows_audit.product_version(item["version"]))
        if qualified:
            restricted = {}
            for code, _ in qualified:
                _, criteria, _ = assessed_bdu[code][1][key]
                if architectures := bdu_assessment.criterion_architectures(criteria):
                    restricted[code] = sorted(architectures)
            if restricted:
                item["bdu_architectures"] = restricted
            primary = next((code for code, basis in qualified if basis == "direct"), qualified[0][0])
            card, opinions = assessed_bdu[primary]
            _, criteria, _ = opinions[key]
            item["primary_bdu"] = {"id": primary, **{key: card.get(key) for key in ("title", "description", "solution")}}
            item["primary_bdu"]["version_criterion"] = criteria.get("version", "")
            item["primary_bdu"]["platform_criterion"] = criteria.get("platform", "")
        represented.update((identifier, *key) for identifier, _ in qualified)
    bdu_without_cve = list(bdu_assessment.bdu_only(assessed_bdu, represented))
    dispositions = {item["id"]: item["status"] for item in review}
    for item in (*matches, *bdu_without_cve):
        item["applicability"] = windows_audit.finding_applicability(item)
        aliases_to_check = item.get("referenced_cves", []) if item["source"] == "bdu" and item["id"].startswith("BDU:") else [item["id"]]
        if item["scope"] == "os" and aliases_to_check and all(code in dispositions for code in aliases_to_check):
            item["applicability"] = {"status": "insufficient", "reason":
                "Источники расходятся по наблюдаемой сборке Windows. Требуется сверка с бюллетенем производителя."}
    review.extend(bdu_assessment.unresolved(assessed_bdu, represented))
    applicability_counts = Counter(item["applicability"]["status"] for item in (*matches, *bdu_without_cve))
    applicability_counts.update(item["status"] for item in review)
    applications, processes = windows_audit.coverage_and_processes(report, matches, available)
    by_application = {(bdu_assessment.product(item["name"]), bdu_assessment.publisher(item["vendor"]),
                       windows_audit.product_version(item["version"])): item for item in applications}
    for item in bdu_without_cve:
        if item["scope"] == "application":
            key = (bdu_assessment.product(item["product"]), bdu_assessment.publisher(item["vendor"]),
                   windows_audit.product_version(item["version"]))
            if key in by_application:
                row = by_application[key]
                row["bdu_ids"] = sorted(set(row.get("bdu_ids", [])) | {item["id"]})
                row["status"] = "matched"
    record_ids = {row["external_id"] for row in records}
    exclusions = [{"id": identifier, **item} for identifier, item in windows_audit.WINDOWS_PLATFORM_EXCLUSIONS.items()
                  if identifier in record_ids and item["product"] in windows_audit.application_targets(report)]
    usable_revisions = {key: value for key, value in revisions.items()
                        if f"windows_{key}_unavailable" not in report["warnings"]}
    system_status = windows_audit.system_catalog_status(report, usable_revisions)
    report["audit"].update(catalogs=revisions, vulnerability_matches=matches, bdu_only=bdu_without_cve,
                           applicability_review=review, applicability_counts=dict(applicability_counts),
                           os_catalog_status=system_status,
                           os_catalog_note=windows_audit.SYSTEM_CATALOG_LABELS[system_status],
                           platform_exclusions=exclusions,
                           version_disagreements=windows_audit.version_disagreements(report),
                           application_assessment=applications, process_assessment=processes,
                           topology=topology or {},
                           catalog_status="evaluated" if "cve" in revisions and
                           "windows_cve_unavailable" not in report["warnings"] else "unavailable")


def store_batch(db, operation, result, batch, catalog=None, topology=None, bdu_cards=(), *, origin=None):
    storage_key = snapshot_storage.load_key()
    fallback = {}
    for outcome, report, profile in batch:
        if report is not None:
            if "audit" in report:
                revisions, records = catalog or ({}, [])
                assess_windows(db, report, revisions, records, bdu_cards, topology)
                if report["warnings"]:
                    outcome["status"] = "partial"
            elif outcome["platform"] == "linux" and not report.get("linux_oval") and (cpe := report.get("cpe")):
                if cpe not in fallback:
                    fallback[cpe] = linux_cpe.evaluate(db, cpe)
                report["linux_cpe"] = fallback[cpe]
            digest = sha256(canonical(report))
            stored = snapshot_storage.seal({
                "project_id": operation["project_id"], "operation_id": operation["id"],
                "asset": outcome["asset"], "sha256": digest, "report": report,
            }, storage_key) if storage_key else report
            saved = db.execute("""
                INSERT INTO managed_inventory_snapshots
                    (project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256, origin_snapshot_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
            """, (operation["project_id"], operation["id"], outcome["asset"], outcome["hostname"], outcome["platform"],
                  outcome["transport"], profile.username, Jsonb(stored), digest, origin)).fetchone()
            outcome["report"] = str(saved["id"])
            result["received"] += 1
        result["outcomes"].append(outcome)


def checkpoint(db, operation, result):
    db.execute("UPDATE server_operations SET result = %s WHERE id = %s AND status = 'running'",
               (Jsonb({"managed_inventory": result}), operation["id"]))


def project_result(operation, actor, task):
    from . import bdu_assessment

    project = operation["project_id"]
    group = groups_for(project).get(task.get("inventory_group"))
    if group is None:
        raise CatalogError("Группа сетевой инвентаризации больше недоступна.")
    group_scope = group_fingerprint(group)
    if "inventory_group_sha256" in task and task["inventory_group_sha256"] != group_scope:
        raise CatalogError("Настройки группы изменились после постановки задания в очередь. Запустите задание повторно.")
    snapshot_storage.load_key()
    first, last = validate_scope(group, task["scope"], task["platform"])
    profiles = group.profiles(task["platform"])
    result = dict(group=group.name, phase="discovery", range_size=int(last) - int(first) + 1,
                  checked=0, scheduled=0, discovered=0, received=0, outcomes=[], window_closed=False,
                  discovery="AD · LDAPS + DNS" if group.directory else (
                      "VMware DHCP" if group.vmware_leases else "DNS" if profiles else "Настроенные сервисы"),
                  services=[])
    with connect() as db:
        if not check_job(db, operation, actor):
            return {"managed_inventory": {**result, "phase": "done", "window_closed": True}}
        try:
            with db.transaction():
                revisions = windows_audit.catalog_revisions(db)
        except Error:
            revisions = {}
        result["catalogs"] = revisions
        checkpoint(db, operation, result)
    directory = None
    if group.directory:
        try:
            directory = set(managed_services.read("directory", group.directory))
        except subprocess.TimeoutExpired as exc:
            raise CatalogError("Превышено время чтения каталога AD через LDAPS.") from exc
        with connect() as db:
            if not check_job(db, operation, actor):
                return {"managed_inventory": {**result, "phase": "done", "window_closed": True}}
    if group.vmware_leases:
        found = discover_vmware(group.vmware_leases, first, last, next(iter(profiles.values())))
    elif profiles:
        found = discover(first, last, profiles)
    else:
        found = {"hosts": []}
    candidates = {}
    for host in found.pop("hosts"):
        if directory is not None and host["hostname"] not in directory:
            continue
        candidates.setdefault(host["hostname"], host)
    hosts = list(candidates.values())
    result.update(found, phase="collecting", discovered=len(hosts),
                  hosts=[{"asset": host["asset"], "hostname": host["hostname"]} for host in hosts])
    with connect() as db:
        checkpoint(db, operation, result)
    networks = tuple(map(ip_network, group.networks))
    workers = int(task["parallelism"])
    topology = {"scope": task["scope"], "method": result["discovery"],
                "discovered": len(hosts), "hosts": [{"address": h["asset"], "hostname": h["hostname"]}
                                                    for h in hosts[:64]]}
    assessed_names = set()
    records = {}
    bdu_names = set()
    bdu_cards = {}
    windows_profile = profiles.get("windows")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0, len(hosts), workers):
            targets = hosts[offset:offset + workers]
            with connect() as db:
                if not check_job(db, operation, actor):
                    result["window_closed"] = True
                    break
                prior = {host["asset"]: file_inventory.previous_pass(db, operation, host, group_scope)
                         for host in targets if windows_profile and not windows_profile.file_roots
                         and windows_profile.covers(host["hostname"])}
            futures = [pool.submit(collect_host, host, profiles, networks, group.linux_oval,
                                   file_walk_scope=group_scope if host["asset"] in prior else None,
                                   file_walk_previous=prior.get(host["asset"])) for host in targets]
            batch = [future.result() for future in futures]
            with connect() as db:
                check_job(db, operation, actor, hold=True)
                names = set().union(*(windows_audit.catalog_names(report) for _, report, _ in batch
                                     if report and "audit" in report)) - assessed_names
                bdu_missing = set().union(*(bdu_assessment.selected_names(report) for _, report, _ in batch
                                           if report and "audit" in report)) - bdu_names
                if bdu_missing:
                    try:
                        with db.transaction():
                            for card in bdu_assessment.cards(db, revisions, bdu_missing):
                                bdu_cards[card["external_id"]] = card
                        bdu_names.update(bdu_missing)
                    except Error:
                        for _, report, _ in batch:
                            if report and "audit" in report:
                                report["warnings"].append("windows_bdu_unavailable")
                if names:
                    try:
                        with db.transaction():
                            for row in windows_audit.published_catalog(db, revisions, names):
                                records[row["external_id"]] = row
                        assessed_names.update(names)
                    except Error:
                        for _, report, _ in batch:
                            if report and "audit" in report:
                                report["warnings"].append("windows_cve_unavailable")
                store_batch(db, operation, result, batch, (revisions or {}, records.values()), topology, bdu_cards.values())
                if offset == 0 or offset // 16 != (offset + workers) // 16:
                    checkpoint(db, operation, result)
    for service in group.services:
        if result["window_closed"]:
            break
        if service.asset.version != first.version or not first <= service.asset <= last:
            continue
        with connect() as db:
            if not check_job(db, operation, actor):
                result["window_closed"] = True
                break
        item = {"asset": str(service.asset), "kind": service.kind, "status": "complete"}
        try:
            item.update(managed_services.read("service", service))
        except subprocess.TimeoutExpired:
            item["status"] = "timeout"
        except (CatalogError, OSError):
            item["status"] = "unavailable"
        result["services"].append(item)
        with connect() as db:
            check_job(db, operation, actor, hold=True)
            checkpoint(db, operation, result)
    return {"managed_inventory": {**result, "phase": "done"}}


def reassessment_result(operation, actor, snapshot_id):
    from . import bdu_assessment

    project = operation["project_id"]
    with connect() as db:
        auth.access(db, actor, project, ("administrator",))
        row = db.execute("""
            SELECT s.*, host(s.asset) AS asset_address
            FROM managed_inventory_snapshots s JOIN server_operations o ON o.id = s.operation_id
            WHERE s.project_id = %s AND s.id = %s AND s.origin_snapshot_id IS NULL AND o.task_id = %s
        """, (project, snapshot_id, operation["task_id"])).fetchone()
        if row is None:
            raise CatalogError("Исходный снимок не найден.")
        if row["platform"] != "windows":
            raise CatalogError("Для пересчёта нужен снимок аудита Windows.")
        row["asset"] = row["asset_address"]
        report = snapshot_storage.open_snapshot(row)["report"]
        audit = report.get("audit")
        if not audit or not audit.get("sections"):
            raise CatalogError("Для пересчёта нужны сохранённые факты аудита Windows.")
        revisions = windows_audit.catalog_revisions(db)
        if not revisions:
            raise CatalogError("Для пересчёта требуется активная редакция БДУ или CVE.")
        topology = audit.get("topology", {})
        report["audit"] = {key: audit[key] for key in ("sections", "findings", "ports") if key in audit}
        report["facts_captured_at"] = report.get("facts_captured_at") or row["captured_at"].astimezone(timezone.utc).isoformat()
        report["reassessment"] = {"origin_snapshot_id": str(row["id"]), "sha256": row["sha256"]}
        report["warnings"] = [warning for warning in report.get("warnings", [])
                              if warning not in ("windows_cve_unavailable", "windows_bdu_unavailable")]
        cards = bdu_assessment.cards(db, revisions, bdu_assessment.selected_names(report))
        records = windows_audit.published_catalog(db, revisions, windows_audit.catalog_names(report))
        outcome = {key: row[key] for key in ("asset", "hostname", "platform", "transport")}
        outcome["status"] = "partial" if report["warnings"] else "complete"
        result = dict(group="Пересчёт снимка Windows", phase="done", range_size=1, checked=0, scheduled=0,
                      discovered=0, received=0, outcomes=[], window_closed=False, discovery="Сохранённый снимок",
                      catalogs=revisions, origin_snapshot_id=str(row["id"]), facts_captured_at=report["facts_captured_at"])
        check_job(db, operation, actor, hold=True)
        store_batch(db, operation, result, [(outcome, report, SimpleNamespace(username=row["identity"]))],
                    (revisions, records), topology, cards, origin=row["id"])
        checkpoint(db, operation, result)
    return {"managed_inventory": result}


def latest_hosts(db, project):
    return db.execute("""
        SELECT DISTINCT ON (asset) id, host(asset) AS address, hostname, report->>'role' AS role, captured_at
        FROM managed_inventory_snapshots WHERE project_id = %s AND origin_snapshot_id IS NULL
        ORDER BY asset, captured_at DESC, id DESC
    """, (project,)).fetchall()


if __name__ == "__main__":
    dns_child()
