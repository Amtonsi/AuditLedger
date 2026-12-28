"""Обнаруживает управляемые DNS-имена и инвентаризирует их в разрешённых пределах проекта."""

import json
import os
import re
import socket
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Literal
from uuid import UUID

from psycopg import Error, sql
from psycopg.types.json import Jsonb
from pydantic import Field, PrivateAttr, StringConstraints, ValidationError, ValidationInfo, model_validator

from . import audit_accounts, auth, linux_cpe, managed_collectors, managed_linux_oval, managed_services, node_sources, snapshot_storage, windows_audit
from . import file_inventory, node_identity, smb_file_search, snapshot_time, windows_platform
from .db import connect
from .model import StrictModel, canonical, sha256
from .sources.base import CatalogError, json_document


MAX_ADDRESSES = 1024
CURRENT_SNAPSHOTS = sql.SQL("""
    SELECT DISTINCT ON (asset) id, project_id, asset, hostname, platform, transport, captured_at, origin_snapshot_id,
           facts_captured_at, facts_submicro_ns
    FROM managed_inventory_snapshots
    WHERE project_id = %(project)s AND origin_snapshot_id IS NULL
    ORDER BY asset, coalesce(facts_captured_at, captured_at) DESC, facts_submicro_ns DESC, captured_at DESC, id DESC
""")
CURRENT_RECENT_ORDER = ("coalesce(s.facts_captured_at, s.captured_at) DESC, s.facts_submicro_ns DESC, "
                        "s.captured_at DESC, s.id DESC")
# Единый downstream предел сохраняет запас выше 19 240 path records.
MAX_SOFTWARE = 32_768
DNS_TIMEOUT = 75
# Бюджет подпроцесса включает запуск и оба поиска Windows — обратный и прямой.
RPC_NAME_TIMEOUT = 20
WEB_WINRM = "web-winrm"
WEB_RPC = "web-rpc"
WEB_RPC_COMBINED = "web-rpc-combined"
WEB_OPTIONS = (WEB_WINRM, WEB_RPC, WEB_RPC_COMBINED)
WEB_NETWORKS = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
RPC_HOST = re.compile(r"[^\W_](?:(?:[^\W_]|-){0,13}[^\W_])?")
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
    "not_configured": "Не настроено", "not_applicable": "Неприменимо",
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
    dns_suffixes: list[str] = Field(max_length=12)
    transport: Literal["ssh", "winrm", "rpc"]
    identity_file: node_sources.LocalPath | None = None
    known_hosts: node_sources.LocalPath | None = None
    password_file: node_sources.LocalPath | None = None
    file_roots: list[WindowsPath] = Field(default_factory=list, max_length=6)
    all_local_disks: bool = False
    allow_winrm_http: bool = False
    _audit_account: tuple[UUID, UUID, UUID] | None = PrivateAttr(default=None)
    _rpc_targets: dict[str, str] = PrivateAttr(default_factory=dict)
    _rpc_profiles: dict[str, tuple[str, tuple[UUID, UUID, UUID]]] = PrivateAttr(default_factory=dict)
    _rpc_group_hashes: dict[str, str] = PrivateAttr(default_factory=dict)
    _rpc_ssh: dict[str, tuple[str, "HostProfile", bool]] = PrivateAttr(default_factory=dict)
    _rpc_smb: dict[str, list[smb_file_search.Folder]] = PrivateAttr(default_factory=dict)

    @model_validator(mode="after")
    def validate_trust(self, info: ValidationInfo):
        if self.allow_winrm_http and (self.transport != "winrm" or not re.fullmatch(r"[^\\@]+[\\@][^\\@]+", self.username)):
            raise ValueError("HTTP fallback requires WinRM and domain Kerberos credentials")
        if self.transport == "rpc":
            if (not (info.context or {}).get("web_rpc") or self.dns_suffixes or self.password_file
                    or self.identity_file or self.known_hosts or self.file_roots or self.all_local_disks):
                raise ValueError("RPC requires an approved Windows workgroup profile")
            return self
        if not self.dns_suffixes:
            raise ValueError("Expected DNS suffixes")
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
        elif (not self.password_file and not (info.context or {}).get("web_winrm")) or self.identity_file or self.known_hosts:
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
    agent_only: bool = False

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
        if not (self.windows or self.linux or self.services or self.agent_only) or (self.linux and self.linux.transport != "ssh"):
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


class WindowsSshTarget(StrictModel):
    project_id: UUID
    asset: Annotated[str, StringConstraints(max_length=15)]
    computer: Annotated[str, StringConstraints(max_length=15)]
    hostname: Annotated[str, StringConstraints(max_length=253)]
    profile: HostProfile
    learn_host_key: bool = False

    @model_validator(mode="after")
    def validate_ssh_target(self):
        address = ip_address(self.asset)
        self.computer = self.computer.casefold()
        self.hostname = self.hostname.rstrip(".").lower()
        if (address.version != 4 or not any(address in network for network in WEB_NETWORKS) or
                not RPC_HOST.fullmatch(self.computer) or not HOST_NAME.fullmatch(self.hostname) or
                self.hostname.split(".", 1)[0] != self.computer or self.profile.transport != "ssh" or
                not self.profile.covers(self.hostname)):
            raise ValueError("SSH bindings require a trusted private Windows identity and an SSH host profile")
        return self


class WindowsSmbTarget(StrictModel):
    project_id: UUID
    asset: Annotated[str, StringConstraints(max_length=15)]
    computer: Annotated[str, StringConstraints(max_length=15)]
    folders: list[smb_file_search.Folder] = Field(min_length=1, max_length=6)

    @model_validator(mode="after")
    def validate_target(self):
        address = ip_address(self.asset)
        self.computer = self.computer.casefold()
        if (address.version != 4 or not any(address in network for network in WEB_NETWORKS)
                or not RPC_HOST.fullmatch(self.computer)):
            raise ValueError("SMB search requires an approved workgroup identity")
        if len({(folder.share.casefold(), folder.path.casefold()) for folder in self.folders}) != len(self.folders):
            raise ValueError("Duplicate SMB folders")
        return self


class RpcSources(StrictModel):
    project_id: UUID
    group_id: GROUP_ID
    directory: managed_services.Directory | None = None
    services: list[managed_services.Service] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def validate_scope(self):
        if any(not any(service.asset in network for network in WEB_NETWORKS) for service in self.services):
            raise ValueError("Additional RPC group services must have private addresses")
        return self


class Manifest(StrictModel):
    groups: list[Group] = Field(max_length=64)
    windows_ssh_targets: list[WindowsSshTarget] = Field(default_factory=list, max_length=256)
    windows_smb_targets: list[WindowsSmbTarget] = Field(default_factory=list, max_length=256)
    rpc_sources: list[RpcSources] = Field(default_factory=list, max_length=64)


def configured_manifest():
    name = os.getenv("AUDIT_MANAGED_INVENTORY_FILE")
    if not name:
        return Manifest(groups=[])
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
        manifest = Manifest.model_validate_json(data)
        if len({(group.project_id, group.id) for group in manifest.groups}) != len(manifest.groups):
            raise ValueError("Duplicate project inventory group")
        if len({(item.project_id, item.asset) for item in manifest.windows_ssh_targets}) != len(manifest.windows_ssh_targets):
            raise ValueError("Duplicate Windows SSH target")
        if len({(item.project_id, item.asset) for item in manifest.windows_smb_targets}) != len(manifest.windows_smb_targets):
            raise ValueError("Duplicate Windows SMB target")
        automatic = [item for item in manifest.windows_ssh_targets if item.learn_host_key]
        if automatic:
            profiles = [item.profile for item in manifest.windows_ssh_targets]
            profiles.extend(profile for group in manifest.groups for profile in group.profiles("any").values())
            counts = Counter(Path(profile.known_hosts).resolve() for profile in profiles if profile.known_hosts)
            if any(counts[Path(item.profile.known_hosts).resolve()] != 1 for item in automatic):
                raise ValueError("Automatic SSH host keys require separate known_hosts files")
        if len({(item.project_id, item.group_id) for item in manifest.rpc_sources}) != len(manifest.rpc_sources):
            raise ValueError("Duplicate auxiliary sources for an RPC group")
    except (OSError, ValueError) as exc:
        raise CatalogError("Настройки сетевой инвентаризации недоступны или неверны.") from exc
    return manifest


def configured_groups_for(project, manifest=None):
    return {group.id: group for group in (manifest or configured_manifest()).groups if group.project_id == project}


def group_options(configured):
    return {f"{group.id}|{scope}": (group, scope) for group in configured.values() for scope in group.networks
            if group.windows or group.linux or any(service.asset in ip_network(scope) for service in group.services)}


def rpc_registries(db, project):
    rows = db.execute("""
        SELECT id, label, sha256, hosts FROM network_inventory_feeds
        WHERE project_id = %s AND kind = 'cmdb' ORDER BY label, id
    """, (project,)).fetchall()
    registries = {}
    for row in rows:
        targets = {}
        for asset, records in row["hosts"].items():
            address = ip_address(asset)
            if address.version != 4 or not any(address in network for network in WEB_NETWORKS):
                continue
            names = {record.get("hostname", "").rstrip(".").split(".", 1)[0].casefold()
                     for record in records}
            if len(names) == 1 and RPC_HOST.fullmatch(next(iter(names))):
                targets[asset] = next(iter(names))
        registries[str(row["id"])] = {"label": row["label"], "sha256": row["sha256"], "targets": targets}
    return registries


def web_windows_group(project, item, account, *, registries=None):
    rpc = item["option"] == WEB_RPC
    if rpc:
        if not account or "@" in account["username"] or "\\" in account["username"]:
            raise CatalogError("Для RPC выберите локальную учётную запись с логином без префикса, например Admin.")
        if item["rpc_username"].casefold() != account["username"].casefold():
            raise CatalogError("Логин учётной записи изменился. Сохраните профиль заново.")
        group = Group.model_validate({
            "id": item["id"], "project_id": project, "name": item["name"],
            "networks": [str(net) for net in WEB_NETWORKS if net.version == 4],
            "windows": {"transport": "rpc", "username": account["username"], "dns_suffixes": []},
        }, context={"web_rpc": True})
        group.windows._audit_account = (project, account["id"], account["revision"])
        if binding := item.get("rpc_registry"):
            registry = (registries or {}).get(binding["id"])
            if not registry or binding["sha256"] != registry["sha256"]:
                raise CatalogError("Утверждённый реестр RPC изменился. Откройте группу, проверьте реестр и сохраните её снова.")
            if not registry["targets"]:
                raise CatalogError("В реестре RPC нужны частные IPv4-адреса с именами компьютеров.")
            group.windows._rpc_targets = registry["targets"]
        return group
    if not account or not re.fullmatch(r"[^\\@]+[\\@][^\\@]+", account["username"]):
        raise CatalogError("Выберите доменную учётную запись Windows в формате ДОМЕН\\пользователь или пользователь@домен.")
    connection = item["winrm"]
    if connection["username"].casefold() != account["username"].casefold():
        raise CatalogError("Логин учётной записи изменился. Сохраните профиль заново.")
    try:
        network = ip_network(connection["network"])
    except ValueError as exc:
        raise CatalogError("Введите разрешённую подсеть в формате CIDR, например 192.168.10.0/24.") from exc
    if not any(network.version == parent.version and network.subnet_of(parent) for parent in WEB_NETWORKS):
        raise CatalogError("В интерфейсе можно настроить профиль для частной IPv4-подсети или локальной IPv6-подсети ULA.")
    try:
        group = Group.model_validate({
            "id": item["id"], "project_id": project, "name": item["name"], "networks": [str(network)],
            "windows": {"transport": "winrm", "username": account["username"], "dns_suffixes": [connection["suffix"]],
                        "allow_winrm_http": connection.get("allow_http", False)},
        }, context={"web_winrm": True})
    except ValidationError as exc:
        raise CatalogError("Введите доменный DNS-суффикс, например corp.example.") from exc
    group.windows._audit_account = (project, account["id"], account["revision"])
    return group


def rpc_combined_group(project, item, groups):
    members = item.get("rpc_groups", [])
    if (not isinstance(members, list) or not 2 <= len(members) <= 31 or
            any(not isinstance(member, str) for member in members) or len(set(members)) != len(members)):
        raise CatalogError("Выберите минимум две разные группы RPC с утверждёнными реестрами.")
    targets, profiles, fingerprints = {}, {}, {}
    for member in sorted(members):
        group = groups.get(member)
        profile = group.windows if group and group.project_id == project else None
        if (profile is None or profile.transport != "rpc" or not profile._rpc_targets or
                profile._audit_account is None or profile._rpc_profiles):
            raise CatalogError("Все участники должны быть действующими группами RPC этого проекта с реестром и учётной записью.")
        fingerprints[member] = group_fingerprint(group)
        for asset, hostname in profile._rpc_targets.items():
            identity = (profile.username, profile._audit_account)
            if asset in targets and (targets[asset] != hostname or profiles[asset] != identity):
                raise CatalogError(f"В группах заданы разные имена или учётные записи для адреса {asset}.")
            targets[asset], profiles[asset] = hostname, identity
    group = Group.model_validate({
        "id": item["id"], "project_id": project, "name": item["name"],
        "networks": [str(net) for net in WEB_NETWORKS if net.version == 4],
        "windows": {"transport": "rpc", "username": next(iter(profiles.values()))[0], "dns_suffixes": []},
    }, context={"web_rpc": True})
    group.windows._rpc_targets = targets
    group.windows._rpc_profiles = profiles
    group.windows._rpc_group_hashes = fingerprints
    return group


def project_groups(configured, saved, accounts, *, project, registries=None):
    groups = dict(configured)
    options = group_options(configured)
    for item in saved:
        if item["id"] in groups or item["option"] == WEB_RPC_COMBINED:
            continue
        if item["option"] in WEB_OPTIONS:
            try:
                groups[item["id"]] = web_windows_group(project, item, accounts.get(item["account"]), registries=registries)
            except CatalogError:
                continue
            continue
        option = options.get(item["option"])
        if option:
            profile, scope = option
            network = ip_network(scope)
            services = [service for service in profile.services if service.asset in network]
            windows = profile.windows
            if reference := item.get("account"):
                account = accounts.get(reference)
                if not account or not audit_accounts.compatible(profile, account):
                    continue
                windows = windows.model_copy()
                windows._audit_account = (profile.project_id, account["id"], account["revision"])
            groups[item["id"]] = profile.model_copy(update={"id": item["id"], "name": item["name"],
                                                            "networks": [scope], "services": services,
                                                            "windows": windows})
    for item in saved:
        if item["option"] == WEB_RPC_COMBINED and item["id"] not in groups:
            try:
                groups[item["id"]] = rpc_combined_group(project, item, groups)
            except CatalogError:
                continue
    return groups


def groups_for(project, *, connection=None):
    manifest = configured_manifest()
    configured = configured_groups_for(project, manifest)
    with (connect() if connection is None else nullcontext(connection)) as db:
        row = db.execute("SELECT inventory_groups FROM projects WHERE id = %s", (project,)).fetchone()
        saved = row["inventory_groups"] if row else []
        accounts = audit_accounts.listing(db, project) if saved else {}
        registries = rpc_registries(db, project) if any(group.get("rpc_registry") for group in saved) else {}
        agent_group = registered_agent_group(db, project)
    groups = project_groups(configured, saved, accounts, project=project, registries=registries)
    if agent_group:
        groups[agent_group.id] = agent_group
    for source in manifest.rpc_sources:
        if source.project_id == project and (group := groups.get(source.group_id)) and group.windows and group.windows.transport == "rpc":
            groups[source.group_id] = group.model_copy(update={"directory": source.directory, "services": source.services})
    bindings = {item.asset: item for item in manifest.windows_ssh_targets if item.project_id == project}
    if bindings:
        for group in groups.values():
            if group.windows and group.windows.transport == "rpc":
                group.windows._rpc_ssh = {asset: (item.hostname, item.profile, item.learn_host_key)
                                          for asset, computer in group.windows._rpc_targets.items()
                                          if (item := bindings.get(asset)) and item.computer == computer}
    smb_bindings = {item.asset: item for item in manifest.windows_smb_targets if item.project_id == project}
    if smb_bindings:
        for group in groups.values():
            if group.windows and group.windows.transport == "rpc":
                group.windows._rpc_smb = {asset: item.folders for asset, computer in group.windows._rpc_targets.items()
                                          if (item := smb_bindings.get(asset)) and item.computer == computer}
    return groups


def registered_agent_group(db, project):
    if db.execute("SELECT 1 FROM endpoint_collectors WHERE project_id = %s AND enabled LIMIT 1",
                  (project,)).fetchone():
        return Group(id="registered-agents", project_id=project, name="Зарегистрированные агенты",
                     networks=[str(network) for network in WEB_NETWORKS if network.version == 4], agent_only=True)
    return None


def rpc_targets_in_scope(profile, first, last):
    if first is None:
        return profile._rpc_targets
    return {asset: name for asset, name in profile._rpc_targets.items() if first <= ip_address(asset) <= last}


def validate_scope(group, scope, platform):
    if not group.agent_only and not group.profiles(platform) and not (platform == "any" and group.services):
        raise CatalogError("Для выбранной платформы в группе требуется учётная запись.")
    if not scope:
        if group.windows and group.windows.transport == "rpc" and group.windows._rpc_targets:
            if len(group.windows._rpc_targets) > MAX_ADDRESSES:
                raise CatalogError(f"В реестре больше {MAX_ADDRESSES} узлов. Укажите область задания.")
            return None, None
        raise CatalogError("Для сетевой инвентаризации укажите IP, подсеть или диапазон.")
    first, last = node_sources.range_bounds(scope)
    if group.windows and group.windows.transport == "rpc":
        if first.version != 4:
            raise CatalogError("Для RPC укажите частную область IPv4.")
        if group.windows._rpc_targets:
            targets = rpc_targets_in_scope(group.windows, first, last)
            if not targets:
                raise CatalogError("В этой области нет адресов из утверждённого реестра RPC.")
            if len(targets) > MAX_ADDRESSES:
                raise CatalogError(f"В области больше {MAX_ADDRESSES} разрешённых узлов. Уточните диапазон.")
            return first, last
    if not any(first in network and last in network for network in map(ip_network, group.networks)):
        raise CatalogError("Диапазон должен входить в одну из сетей, разрешённых для выбранной группы.")
    if int(last) - int(first) + 1 > MAX_ADDRESSES:
        raise CatalogError(f"Один запуск охватывает до {MAX_ADDRESSES} адресов. Разделите диапазон на части.")
    if group.vmware_leases and first.version != 4:
        raise CatalogError("Для DHCP VMware укажите диапазон IPv4.")
    return first, last


def group_fingerprint(group):
    data = group.model_dump(mode="json")
    for platform in ("windows", "linux"):
        if data[platform] and not data[platform]["allow_winrm_http"]:
            del data[platform]["allow_winrm_http"]
    for key in ("directory", "services", "linux_oval"):
        if not data[key]:
            del data[key]
    if "directory" in data and not data["directory"]["fallback_hosts"]:
        del data["directory"]["fallback_hosts"]
    for service in data.get("services", []):
        if not service["fallback_dsns"]:
            del service["fallback_dsns"]
        if service["kind"] != "snmpv3":
            service.pop("snmp_user", None)
            service.pop("snmp_config_dir", None)
        if service["snmp_community_file"] is None:
            del service["snmp_community_file"]
    if account := getattr(group.windows, "_audit_account", None):
        data["audit_account"] = [str(value) for value in account]
    if targets := getattr(group.windows, "_rpc_targets", None):
        data["rpc_targets"] = targets
    if members := getattr(group.windows, "_rpc_group_hashes", None):
        data["rpc_groups"] = members
    if ssh_targets := getattr(group.windows, "_rpc_ssh", None):
        data["rpc_ssh"] = {asset: [name, profile.model_dump(mode="json", exclude={"allow_winrm_http"})]
                           for asset, (name, profile, _) in ssh_targets.items()}
        if enrolled := sorted(asset for asset, (_, _, automatic) in ssh_targets.items() if automatic):
            data["rpc_ssh_enrollment"] = enrolled
    if smb_targets := getattr(group.windows, "_rpc_smb", None):
        data["rpc_smb"] = {asset: [folder.model_dump(mode="json") for folder in folders]
                           for asset, folders in smb_targets.items()}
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


def rpc_dns_host(asset):
    try:
        hostname = socket.gethostbyaddr(asset)[0].rstrip(".")
        computer = hostname.split(".", 1)[0]
        if RPC_HOST.fullmatch(computer) and (hostname == computer or len(hostname) <= 253 and HOST_NAME.fullmatch(hostname.lower())):
            addresses = {record[4][0] for record in socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM)}
            if asset in addresses:
                return asset, {"asset": asset, "hostname": computer}
    except OSError:
        pass
    return asset, None


def dns_child():
    inputs = json.load(sys.stdin)
    if "rpc" in inputs:
        _, host = rpc_dns_host(inputs["rpc"])
        print(json.dumps(host["hostname"] if host else ""), flush=True)
        return
    with ThreadPoolExecutor(max_workers=16) as pool:
        if inputs.get("names_only"):
            futures = [pool.submit(rpc_dns_host, address) for address in inputs["addresses"]]
        else:
            futures = [pool.submit(dns_lookup, address, inputs["suffixes"]) for address in inputs["addresses"]]
        for future in as_completed(futures):
            print(json.dumps(future.result()), flush=True)


def discover(first, last, profiles, *, names_only=False):
    address_type = type(first)
    addresses = [str(address_type(number)) for number in range(int(first), int(last) + 1)
                 if not (ip := address_type(number)).is_multicast and not ip.is_unspecified and not ip.is_link_local]
    inputs = {"addresses": addresses, "names_only": names_only,
              "suffixes": sorted({name for profile in profiles.values() for name in profile.dns_suffixes})}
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


def rpc_computer(asset):
    try:
        proc = subprocess.run([sys.executable, "-m", "auditledger.managed_inventory"],
                              input=canonical({"rpc": asset}), capture_output=True, timeout=RPC_NAME_TIMEOUT,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False)
        computer = json.loads(proc.stdout) if proc.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return ""
    return computer if isinstance(computer, str) and RPC_HOST.fullmatch(computer) else ""


def discover_vmware(path, first, last, profile, *, now=None):
    """Читает только активные аренды IPv4, чтобы выбрать кандидатов для проверки по SSH."""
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


_MSI_OPERATIONS = ("CreateObject", "ProductsEx", "Enumerator", "Product", "MsiEnumProductsExW")


def _copy_msi_contexts(raw, section):
    """Legacy MSI reports can describe machine and user enumeration separately."""
    if not isinstance(raw, dict):
        return
    contexts = {}
    for name in ("machine", "users"):
        if name not in raw:
            continue
        item = raw[name] if isinstance(raw[name], dict) else {}
        context = {}
        status = item.get("status")
        if status in ("complete", "partial", "unavailable"):
            context["status"] = status
        invalid = False
        for key in ("query_ok", "query_errors", "enumerated", "records", "errors"):
            value = item.get(key)
            if type(value) is int and 0 <= value <= MAX_SOFTWARE:
                context[key] = value
            elif key in item:
                invalid = True
        if item.get("failed_operation") in _MSI_OPERATIONS:
            context["failed_operation"] = item["failed_operation"]
        hr = item.get("hresult")
        if type(hr) is int and -(2**31) <= hr < 2**32:
            context["hresult"] = hr
        if status == "complete" and (invalid or context.get("query_errors") or context.get("errors")
                                     or context.get("failed_operation") or context.get("hresult")):
            context["status"] = "partial"
        if context.get("status") != "complete" and section["status"] == "complete":
            section["status"] = "partial"
        if context:
            contexts[name] = context
    if contexts:
        section["contexts"] = contexts


def _msi_failure(row):
    if (isinstance(row, dict) and row.keys() == {"property", "native_status"}
            and row["property"] in ("InstallState", "InstalledProductName", "VersionString", "Publisher")
            and type(row["native_status"]) is int and 0 <= row["native_status"] < 2**32):
        return row.copy()
    return None


def _copy_failures(item, section, validator, limit, maximum):
    supplied = item.get("failures")
    overflow = 0
    if isinstance(supplied, list):
        section["failures"] = [failure for value in supplied[:limit] if (failure := validator(value)) is not None]
        overflow = max(0, len(supplied) - limit)
    dropped = item.get("failures_dropped")
    if type(dropped) is int and 0 <= dropped <= maximum:
        section["failures_dropped"] = min(maximum, dropped + overflow)
    elif overflow:
        section["failures_dropped"] = min(maximum, overflow)


def windows_coverage(raw, platform=None):
    if not isinstance(raw, dict):
        raw = {}
    coverage = {}
    for source in WINDOWS_SOURCES:
        item = raw.get(source)
        if not isinstance(item, dict):
            item = {}
        status = item.get("status")
        # Выпуски Windows до 8 / Server 2012 не поддерживают регистрации AppX.
        if source == "appx" and platform and platform.build[:2] < (6, 2) and not item.get("records"):
            coverage[source] = {"status": "not_applicable", "records": 0}
            continue
        if (not isinstance(status, str) or status not in SOFTWARE_COVERAGE_LABELS
                or status == "not_applicable"):
            status = "unavailable"
        if status == "not_configured" and source != "files":
            status = "unavailable"
        section = {"status": status, "records": 0}
        for field in ("records", "errors", "profiles", "profiles_unloaded", "profiles_offline_read"):
            value = item.get(field)
            maximum = 2**63 - 1 if source == "files" and field in ("records", "errors") else MAX_SOFTWARE
            if type(value) is int and 0 <= value <= maximum:
                section[field] = value
            elif field in item and status == "complete":
                # Older reports omit counters. An explicitly unreadable count is different.
                section["status"] = "partial"
        if item.get("limited") is True:
            section["limited"] = True
        # An optimistic status cannot override an explicit restriction or a collection error.
        msi_code = item.get("native_status")
        dropped = item.get("failures_dropped")
        if status == "complete" and (
            section.get("limited") or section.get("errors") or section.get("profiles_unloaded")
            or (source in ("msi", "files") and (
                (type(dropped) is int and dropped > 0)
                or (isinstance(item.get("failures"), list) and item["failures"])
            ))
            or (source == "msi" and (
                item.get("scope") == "machine/current-user"
                or (type(msi_code) is int and 0 < msi_code < 2**32)
            ))
        ):
            section["status"] = "partial"
        if source == "msi":
            _copy_msi_contexts(item.get("contexts"), section)
        if source == "msi" and (item.get("status") in ("partial", "unavailable") or section["status"] == "partial"):
            for field, allowed in (
                ("stage", ("CreateObject", "ProductsEx")),
                ("failed_operation", _MSI_OPERATIONS),
                ("fallback", ("Installer.Products", "Installer.ProductsEx", "MsiEnumProductsExW")),
                ("scope", ("machine/current-user",)),
            ):
                if item.get(field) in allowed:
                    section[field] = item[field]
            hr = item.get("hresult")
            if type(hr) is int and -(2**31) <= hr < 2**32:
                section["hresult"] = hr
            code = item.get("native_status")
            if type(code) is int and 0 < code < 2**32:
                section["native_status"] = code
        if source == "appx" and item.get("scope") == "current-user" and status in ("complete", "partial"):
            section.update(scope="current-user", status="partial")
        if source == "msi":
            _copy_failures(item, section, _msi_failure, 32, 2**32 - 1)
        if source == "files":
            _copy_failures(item, section, file_inventory.validated_failure, 64, 2**63 - 1)
        capabilities = item.get("capabilities")
        if source == "registry" and isinstance(capabilities, list) and "install_location" in capabilities:
            section["capabilities"] = ["install_location"]
        if source == "files":
            # A directory sample and its counters can arrive without a root listing.
            if isinstance(item.get("roots"), list):
                section["roots"] = [path for value in item["roots"][:26] if (path := text(value, 235))]
            if item.get("scope") in ("drive_roots", "wmi_directories"):
                section["scope"] = item["scope"]
            if item.get("scope") == "drive_roots" and not section.get("roots") and section["status"] == "complete":
                section["status"] = "partial"
            if item.get("scope") == "wmi_directories":
                directories = item.get("directories")
                section["directories"] = [
                    {"path": directory["path"], "status": directory["status"], "records": directory["records"]}
                    for directory in (directories[:2] if isinstance(directories, list) else [])
                    if isinstance(directory, dict)
                    and file_inventory.local_path(directory.get("path"))
                    and directory.get("status") in ("collected", "partial", "unavailable", "skipped")
                    and type(directory.get("records")) is int and 0 <= directory["records"] < 2**64
                ]
                if section["status"] == "complete" and (
                    len(section["directories"]) != 2 or len(directories) != 2
                    or any(entry["status"] != "collected" for entry in section["directories"])
                ):
                    section["status"] = "partial"
            if item.get("all_local_disks") is True:
                section["all_local_disks"] = True
                for field in ("files_seen", "directories_seen", "binaries_seen", "reparse_skipped"):
                    count = item.get(field)
                    if type(count) is int and 0 <= count < 2**64:
                        section[field] = count
            denied = item.get("access_denied")
            if type(denied) is int and 0 <= denied <= section.get("errors", 0):
                section["access_denied"] = denied
        coverage[source] = section
    return coverage


def _modern_file_version(item):
    """Windows may report a compatibility file version alongside the actual product version."""
    def parts(value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,10}){3}", value):
            return None
        numbers = tuple(map(int, value.split(".")))
        return numbers if max(numbers) < 2**32 else None

    vendor = item.get("vendor")
    if (item.get("source") != "files" or not isinstance(vendor, str) or not vendor.isascii()
            or vendor.lower() != "microsoft corporation"):
        return item
    version, product = parts(item.get("version")), parts(item.get("product_version"))
    if (version and product and version[:2] == (6, 2) and product[:2] == (10, 0)
            and version[2] == product[2]):
        file_version = text(item.get("file_version"), 160) or item["version"]
        return {**item, "version": item["product_version"], "file_version": file_version}
    return item


def windows_software(rows, with_sources, *, install_location_capability=False, modern_windows=False):
    software = []
    by_identity = {}
    for item in rows:
        if not isinstance(item, dict) or not (name := text(item.get("name"))):
            continue
        if modern_windows:
            item = _modern_file_version(item)
        row = {"name": name, "version": text(item.get("version"), 160), "vendor": text(item.get("vendor"))}
        source = item.get("source")
        if not isinstance(source, str) or source not in WINDOWS_SOURCES:
            # A legacy list can mix flat rows with observations from known
            # sources. Missing coverage must not discard the latter's evidence.
            if not with_sources:
                software.append(row)
            continue
        reference = text(item.get("reference"), 384)
        evidence = {"source": source, "reference": reference}
        view = item.get("registry_view")
        if source in ("registry", "user_registry") and type(view) is int and view in (32, 64):
            evidence["registry_view"] = view
        for field in ("value", "install_home"):
            if observed := text(item.get(field), 384):
                evidence[field] = observed
        if source == "registry" and install_location_capability:
            if location := text(item.get("install_location"), 384):
                evidence["install_location"] = location
        if source == "files":
            for field in ("product_version", "file_version"):
                if version := text(item.get(field), 160):
                    evidence[field] = version
        architecture = text(item.get("architecture"), 12).lower()
        if ((source in ("appx", "files") and architecture in windows_audit.APPLICATION_ARCHITECTURES)
                or (source == "appx" and architecture == "neutral")):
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


def _rpc_file_text(value, limit):
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if len(value) > limit or re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", value):
        return ""
    return value


def _rpc_file_result(name, candidates):
    missing = {"relative_path": name, "path": name, "status": "unreported"}
    if not candidates:
        return missing
    row = candidates[0]
    # JSON equality must distinguish a numeric size from a boolean flag.
    if len(candidates) > 1:
        first = canonical(row)
        if any(canonical(other) != first for other in candidates[1:]):
            return {**missing, "observations": candidates}
    status = row.get("status")
    path = _rpc_file_text(row.get("path"), 384)
    version = _rpc_file_text(row.get("version"), 160)
    normalized = status == "unreported" and path == name
    suffix = path[-len(name) - 1:]
    if not normalized and (
        not isinstance(status, str) or status not in windows_audit.FILE_COLLECTION_STATES
        or not re.fullmatch(r"[A-Za-z]:\\.+", path)
        or not suffix.isascii() or suffix.lower() != "\\" + name.lower()
        or (status == "collected" and not version)
    ):
        return {**missing, "observations": candidates}
    record = {**row, "relative_path": name, "path": path}
    record.pop("version", None)
    record.pop("size", None)
    if status == "collected":
        record["version"] = version
    size = row.get("size")
    if status in ("collected", "no_version") and type(size) is int and 0 <= size < 2**63:
        record["size"] = size
    return record


def rpc_file_evidence(section, document):
    """Only reconcile an identified RPC sample. Never infer a file request from a protocol alone."""
    if (document.get("protocol") != managed_collectors.INVENTORY_PROTOCOL or document.get("registry_only") is True
            or section["status"] not in ("partial", "collected")):
        return section
    # An archived double envelope predates the direct RPC sample.
    original = document["rpc_sections"]["system_files"]["value"]
    value = section["value"]
    scope = value.get("scope")
    if isinstance(scope, str) and not scope.strip():
        scope = None
    if (not isinstance(original.get("files"), list)
            or not isinstance(value.get("additional_observations", []), list)
            or scope not in (None, "system_sample")
            or ("source" in value and value["source"] != "WMI:CIM_DataFile")):
        return section
    names = list(managed_collectors.RPC_SYSTEM_FILES)
    explicit = [source[key] for source in (document, value) for key in ("system_file_plan", "expected") if key in source]
    if any(plan != names for plan in explicit):
        return section
    observations = {name.lower(): [] for name in names}
    extras = list(value.get("additional_observations", []))
    for row in value["files"]:
        relative = row.get("relative_path")
        if isinstance(relative, str) and relative.isascii() and relative.lower() in observations:
            observations[relative.lower()].append(row)
        else:
            extras.append(row)
    tagged = value.get("source") == "WMI:CIM_DataFile" and scope == "system_sample"
    if not (explicit or tagged or any(observations.values())):
        return section
    files = [_rpc_file_result(name, observations[name.lower()]) for name in names]
    evidence = {**value, "scope": "system_sample", "files": files}
    if extras:
        evidence["additional_observations"] = extras
    return {**section, "status": "partial", "value": evidence}


def _registry_value(kind, value):
    if not isinstance(value, str):
        return False
    if kind in ("reg_sz", "reg_expand_sz"):
        return ("\0" not in value and not re.search(r"[\ud800-\udfff]", value)
                and len(value.encode("utf-8")) <= 32768)
    if kind != "reg_dword" or not re.fullmatch(r"\+?[0-9]+", value):
        return False
    # Compare the significant digits without converting unbounded strings to int.
    digits = value.removeprefix("+").lstrip("0")
    return len(digits) < 10 or (len(digits) == 10 and digits <= "4294967295")


def windows_registry_facts(source):
    """Match the native importer. Missing, unavailable and conflicting views are distinct."""
    if not isinstance(source, dict) or len(source) > 4096:
        return {}
    result = {}
    for reference, rows in source.items():
        prefix = "HKEY_LOCAL_MACHINE\\"
        if not isinstance(reference, str) or not reference.startswith(prefix):
            continue
        path = reference[len(prefix):]
        if (not path or re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", path)
                or len(path.encode("utf-8")) > 2048 or not isinstance(rows, list) or len(rows) > 8):
            continue
        views = {}
        for row in rows:
            if not isinstance(row, dict) or row.get("windows_view") not in ("32_bit", "64_bit"):
                continue
            view, status = row["windows_view"], row.get("status")
            unavailable = {"windows_view": view, "status": "unavailable"}
            fact = unavailable
            if "type" not in row and "value" not in row:
                if status == "absent" or (status == "complete" and "!" not in path):
                    fact = {"windows_view": view, "status": status}
            elif status == "complete" and "!" in path and _registry_value(row.get("type"), row.get("value")):
                fact = {"windows_view": view, "status": status, "type": row["type"], "value": row["value"]}
            views[view] = unavailable if view in views and views[view] != fact else fact
        if views:
            result[reference] = list(views.values())
    return result


def windows_node_identity(document, host, inventory=None):
    inventory = inventory if isinstance(inventory, dict) else {}
    outer = node_identity.dns_name(document.get("dns_name"))
    inner = node_identity.dns_name(inventory.get("dns_name"))
    full = {name for name in (outer, inner, node_identity.dns_name(host)) if "." in name}
    if len(full) > 1:
        raise CatalogError("Имя Windows в снимке не соответствует источнику.")
    return {
        "dns_name": next(iter(full), outer or inner),
        "netbios_name": (node_identity.netbios_name(document.get("netbios_name"))
                         or node_identity.netbios_name(inventory.get("netbios_name"))
                         or node_identity.netbios_name(host)),
    }


def _installation_path(value):
    return (isinstance(value, str) and not re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", value)
            and 4 <= len(value.encode("utf-8")) <= 384)


def _installation_root(root, hive, *, nodejs):
    if (not isinstance(root, dict) or root.keys() != {"hive", "key", "value"}
            or root["hive"] != hive or not isinstance(root["key"], str) or not isinstance(root["value"], str)):
        return None
    key, path = root["key"], root["value"]
    # Bound the original UTF-8 value, including the optional Node.js separator.
    if not _installation_path(path):
        return None
    if nodejs:
        if not key.isascii() or key.lower() != r"software\node.js":
            return None
        key = r"SOFTWARE\Node.js"
        path = path.removesuffix("\\")
    else:
        software = key.partition("\\")[2] if hive == "HKEY_USERS" else key
        if (len(key) > 384 or not key.isascii() or re.search(r"[\x00-\x1f\x7f]", key)
                or not re.fullmatch(r"Software\\Mozilla\\Mozilla Firefox\\[^\\/]+", software)):
            return None
    if (not re.fullmatch(r'[A-Za-z]:\\[^:/*?"<>|]+', path)
            or any(not ch.isascii() and (ord(ch) > 0xffff or not ch.isalnum()) for ch in path)
            or any(not part or part.endswith((".", " ")) for part in path.split("\\")[1:])):
        return None
    return {"hive": hive, "key": key, "value": root["value"]}


def _application_home(fact, *, nodejs):
    fields = {"status", "native", "wow64"}
    if not nodejs:
        fields.add("users")
    states = ("complete", "partial", "error", "unavailable") if nodejs else ("complete",)
    if not isinstance(fact, dict) or fact.keys() != fields or fact["status"] not in states:
        return None
    result = {"status": fact["status"]}
    for field in ("native", "wow64"):
        root = fact[field]
        valid = _installation_root(root, "HKEY_LOCAL_MACHINE", nodejs=nodejs) if root is not None else None
        if root is not None and valid is None:
            return None
        result[field] = valid
    if not nodejs:
        users = fact["users"]
        if not isinstance(users, list) or len(users) > 32:
            return None
        result["users"] = [_installation_root(root, "HKEY_USERS", nodejs=False) for root in users]
        if None in result["users"]:
            return None
    return result


def _application_facts(data):
    """Retain the native importer's bounded application paths and typed registry views."""
    output = {}
    folders = data.get("program_files")
    if isinstance(folders, dict):
        valid = {key: folders[key] for key in ("directory", "directory_x86") if _installation_path(folders.get(key))}
        if valid:
            output["program_files"] = valid
    for field in ("java_home", "thunderbird_home"):
        if _installation_path(data.get(field)):
            output[field] = data[field]
    for field in ("firefox_home", "nodejs_home"):
        if home := _application_home(data.get(field), nodejs=field == "nodejs_home"):
            output[field] = home
    packages = data.get("nodejs_packages")
    if (isinstance(packages, dict) and packages.keys() == {"status"}
            and packages["status"] in ("complete", "partial", "error", "unavailable")):
        output["nodejs_packages"] = {"status": packages["status"]}
    return output


def _windows_rows(data, name, warnings):
    """An omitted optional array is distinct from an unreadable array or a partial list."""
    rows = data.get(name, [])
    valid = []
    if isinstance(rows, list):
        if name == "updates":
            valid = [value for row in rows if (value := text(row, 80))]
        else:
            with_sources = "software_coverage" in data
            valid = [row for row in rows if isinstance(row, dict) and text(row.get("name"))
                     and (not with_sources or (isinstance(row.get("source"), str)
                                               and row["source"] in WINDOWS_SOURCES))]
    if not isinstance(rows, list) or len(valid) != len(rows):
        warning = f"{name}_rows_invalid" if valid else f"{name}_unavailable"
        if warning not in warnings:
            warnings.append(warning)
    return valid


def _limit_software_coverage(coverage, rows, warnings, data):
    # Count observations before grouping. An omitted list supplies no rows
    # to support a positive count. Older sources may omit the count itself.
    raw = data.get("software_coverage")
    if isinstance(raw, dict):
        counts = Counter(row["source"] for row in rows)
        for source, section in coverage.items():
            if section["status"] not in ("complete", "partial"):
                continue
            count = counts[source]
            if count and "records" not in raw[source] and (source == "files" or count <= MAX_SOFTWARE):
                # An observed count describes the attached rows only. Never promote
                # a partial source or replace even an explicit zero from a provider.
                section.update(records=count, records_source="observed_rows")
            elif section["records"] != count:
                section["status"] = "partial"
    if any(flag in warnings for flag in ("software_unavailable", "software_truncated", "software_rows_invalid")):
        unavailable = not rows and "software_unavailable" in warnings
        for section in coverage.values():
            if section["status"] in ("complete", "partial"):
                section["status"] = "unavailable" if unavailable else "partial"
    if "msi_ex_unavailable" in warnings and coverage["msi"]["status"] == "complete":
        coverage["msi"]["status"] = "partial"
    scopes = {"appx": "current-user", "msi": "machine/current-user"}
    for row in rows:
        source = row["source"]
        if source in scopes and row.get("scope") == scopes[source]:
            if coverage[source]["status"] in ("complete", "partial"):
                coverage[source].update(scope=scopes[source], status="partial")


def windows_lists(data, report, *, file_walk_scope=None, file_walk_previous=None, legacy=False):
    """Validate the same inventory rows for WSH and current Windows snapshots."""
    warnings = data.get("warnings")
    report["warnings"] = list(dict.fromkeys(warning for warning in warnings if warning in (
        "software_unavailable", "updates_unavailable", "software_truncated", "updates_truncated",
        "software_rows_invalid", "updates_rows_invalid", "msi_ex_unavailable",
    ))) if isinstance(warnings, list) else []
    if data.get("format") == "auditledger-windows-legacy/1" and isinstance(data.get("coverage"), dict):
        state = data["coverage"].get("updates")
        if state in ("collected", "partial", "unavailable"):
            report.setdefault("coverage", {})["updates"] = state
            if state == "unavailable" and "updates_unavailable" not in report["warnings"]:
                report["warnings"].append("updates_unavailable")
    updates = sorted(set(_windows_rows(data, "updates", report["warnings"])))
    software = _windows_rows(data, "software", report["warnings"])
    # Keep all updates already accepted in flat, byte-limited legacy archives.
    if not legacy and len(updates) > 4096:
        if "updates_truncated" not in report["warnings"]:
            report["warnings"].append("updates_truncated")
        updates = updates[:4096]
    report["updates"] = updates
    with_sources = "software_coverage" in data
    coverage = {}
    if with_sources:
        platform = windows_platform.from_report(report)
        coverage = windows_coverage(data["software_coverage"], platform)
        _limit_software_coverage(coverage, software, report["warnings"], data)
        report["software_coverage"] = coverage
    report["software"] = windows_software(
        software, with_sources,
        install_location_capability="install_location" in coverage.get("registry", {}).get("capabilities", ()),
        modern_windows=not legacy and report["release"].startswith("10.0."),
    )
    if with_sources:
        if file_walk_scope is not None:
            file_inventory.apply_pass(report, data.get("file_walk_progress"), file_walk_previous, file_walk_scope)
        if any(item["status"] in ("partial", "unavailable") for item in report["software_coverage"].values()):
            report["warnings"].append("windows_software_incomplete")


def windows_report(raw, *, file_walk_scope=None, file_walk_previous=None, rpc=False):
    data = json_document(raw)
    if not isinstance(data, dict) or data.get("platform") != "windows" or not text(data.get("os")):
        raise CatalogError("Ответ Windows не содержит идентификацию ОС.")
    report = {field: text(data.get(field)) for field in ("host", "os", "release", "build", "architecture", "manager")}
    report.update(_application_facts(data))
    if facts := windows_registry_facts(data.get("registry_facts")):
        report["registry_facts"] = facts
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
    windows_lists(data, report, file_walk_scope=file_walk_scope, file_walk_previous=file_walk_previous)
    if rpc and data.get("update_scope") == "wmi_qfe":
        report["update_scope"] = "wmi_qfe"
    if report["host"]:
        report["node_identity"] = windows_node_identity(data, report["host"])
    if rpc:
        observed = data.get("rpc_sections")
        documents = [observed] if isinstance(observed, dict) else []
        sections = windows_audit.complete_agentless_sections(documents, report)
        sections["system_files"] = rpc_file_evidence(sections["system_files"], data)
        if any(row["status"] in ("partial", "unavailable") for row in sections.values()):
            report["warnings"].append("windows_audit_incomplete")
        report["audit"] = {"sections": sections, "ports": [], "findings": windows_audit.findings(sections)}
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


def assess_linux(report, profiles):
    if not profiles:
        return
    from .maintenance import root

    selector = (report.get("distribution_id"), report.get("distribution_version"), report["manager"])
    rule_set = next((rule for rule in profiles if (rule.distribution_id, rule.distribution_version, rule.manager) == selector), None)
    if rule_set is None:
        report["warnings"].append("linux_oval_no_profile")
        return
    try:
        report["linux_oval"] = managed_linux_oval.evaluate(report, rule_set, root())
        counts = report["linux_oval"]["counts"]
        if any(counts.get(status, 0) for status in ("unknown", "error", "not evaluated")):
            report["warnings"].append("linux_oval_incomplete")
    except (CatalogError, node_sources.SourceError, OSError):
        report["warnings"].append("linux_oval_unavailable")


def inventory_receipt(report, transport):
    warnings = set(report.get("warnings", []))
    sections = {"system": "collected"}
    if "software_coverage" in report:
        sections.update({f"software.{name}": "collected" if row["status"] == "complete" else row["status"]
                         for name, row in report["software_coverage"].items()})
    elif "software" in report:
        sections["software"] = ("unavailable" if "software_unavailable" in warnings else
                                "partial" if warnings & {"software_rows_invalid", "software_truncated"} else "collected")
    audit = report.get("audit", {}).get("sections", {})
    sections.update({name: row["status"] for name, row in audit.items()})
    if smb := report.get("smb_file_search"):
        sections["files.smb"] = ({"complete": "collected", "partial": "partial"}
                                 .get(smb["status"], smb["status"]))
    if registry := report.get("wmi_registry"):
        sections["registry.wmi"] = {"complete": "collected"}.get(registry["status"], registry["status"])
    coverage = report.get("coverage")
    updates = coverage.get("updates") if isinstance(coverage, dict) else None
    if "updates" in report and (report.get("os_source") or updates in ("collected", "partial", "unavailable")):
        partial = (updates == "partial" or warnings & {"updates_rows_invalid", "updates_truncated"}
                   or report.get("update_scope") == "wmi_qfe")
        sections["updates"] = ("unavailable" if updates == "unavailable" or "updates_unavailable" in warnings else
                               "partial" if partial else "collected")
    receipt = {"protocol": managed_collectors.INVENTORY_PROTOCOL, "transport": transport, "sections": sections}
    sample = windows_audit.section_value(audit, "system_files")
    if sample.get("scope") == "system_sample":
        files = sample.get("files")
        files = files if isinstance(files, list) else []
        outcomes = Counter()
        for row in files:
            status = row.get("status") if isinstance(row, dict) else None
            if not isinstance(status, str) or status not in windows_audit.FILE_COLLECTION_STATES:
                status = "unreported"
            outcomes[status] += 1
        receipt["system_files"] = {"requested": len(files), "outcomes": dict(outcomes)}
    return receipt


def supplement_wmi_registry(report, profile, candidate):
    sources = report.get("software_coverage")
    if not sources or sources["registry"]["status"] == "complete":
        return
    original = sources["registry"]["status"]
    result = report["wmi_registry"] = {"status": "unavailable", "original": original, "used": False}
    try:
        status, raw = managed_collectors.read_rpc(profile, candidate, registry_only=True)
        if status != "collected" or not raw:
            result["status"] = status
            return
        registry = windows_report(raw)
        from . import snapshot_supplement

        # A shared short name cannot resolve conflicting fully qualified names.
        names = (node_identity.dns_name(candidate["computer"]),
                 report.get("node_identity", {}).get("dns_name", ""),
                 registry.get("node_identity", {}).get("dns_name", ""))
        host_identity = node_identity.snapshot_names({}, registry["host"])
        if (len({name for name in names if "." in name}) > 1
                or not snapshot_supplement.same_host(report, {**registry, "node_identity": host_identity},
                                                     candidate["computer"])):
            result["status"] = "untrusted"
            return
        if "software_unavailable" in registry["warnings"]:
            return
        coverage = registry["software_coverage"]["registry"]
        # Products are grouped before this merge. A product may also have MSI or
        # per-user evidence, but only its registry observations belong here.
        records = []
        for row in registry["software"]:
            if row["kind"] == "application":
                evidence = [item for item in row["evidence"] if item["source"] == "registry"]
                if evidence:
                    records.append({**row, "evidence": evidence})
    except subprocess.TimeoutExpired:
        result["status"] = "timeout"
        return
    except (CatalogError, Error, KeyError, TypeError, ValueError, OSError):
        result["status"] = "failed"
        return
    result.update(status=coverage["status"], records=sum(len(row["evidence"]) for row in records))
    if original not in ("partial", "unavailable") or coverage["status"] not in ("partial", "complete"):
        return
    # Сохранять существующие наблюдения приложений и присоединять независимые свидетельства реестра.
    packages = {(row["name"].casefold(), row["version"].casefold(), row["vendor"].casefold()): row
                for row in report["software"] if row["kind"] == "application"}
    added = 0
    for row in records:
        identity = row["name"].casefold(), row["version"].casefold(), row["vendor"].casefold()
        if current := packages.get(identity):
            extra = [item for item in row["evidence"] if item not in current["evidence"]]
            current["evidence"].extend(extra)
            added += len(extra)
        else:
            report["software"].append(row)
            added += len(row["evidence"])
    # A second provider may fill gaps, but does not certify the first provider's scope.
    if original == "partial" and not added:
        return
    if original == "unavailable":
        sources["registry"] = coverage
    observed = sum(item["source"] == "registry" for row in report["software"] for item in row["evidence"])
    sources["registry"]["records"] = max(sources["registry"]["records"], observed)
    result.update(used=True, added_records=added)
    if all(entry["status"] not in ("partial", "unavailable") for entry in sources.values()):
        report["warnings"] = [warning for warning in report["warnings"] if warning != "windows_software_incomplete"]


def collector_address(candidate):
    address = ip_address(candidate["asset"])
    if candidate.get("addresses") != [str(address)]:
        return None
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    try:
        # Запрашивать исходный адрес у локальной таблицы маршрутизации без отправки пакета.
        with socket.socket(family, socket.SOCK_DGRAM) as route:
            route.connect((str(address), 9))
            source = ip_address(route.getsockname()[0])
    except OSError:
        return None
    if source != address and not (source.is_loopback or source.is_unspecified):
        return str(source)
    return None


def collect_host(candidate, profiles, networks, linux_profiles=(), *, file_walk_scope=None, file_walk_previous=None):
    matched = {name: profile for name, profile in profiles.items()
               if profile.transport == "rpc" or profile.covers(candidate["hostname"])}
    outcome = {"asset": candidate["asset"], "hostname": candidate["hostname"], "status": "unavailable"}
    for platform, profile in matched.items():
        outcome.update(platform=platform, transport=profile.transport)
        rpc_route = profile.transport == "rpc"
        rpc_profile = None
        target = candidate
        local_https = False
        if platform == "windows" and not profile.file_roots and file_walk_scope is not None:
            cursor = file_walk_previous["file_walk"]["cursor"] if file_walk_previous else {}
            target = {**candidate, "file_walk_cursor": cursor}
        try:
            if profile.transport == "winrm":
                if any(not any(ip_address(value) in network for network in networks)
                       for value in candidate["addresses"]):
                    return {**outcome, "status": "untrusted"}, None, profile
                status, raw = managed_collectors.read_winrm(profile, target)
                if status == "unavailable" and profile.allow_winrm_http:
                    outcome["winrm_status"] = status
                    status, raw = managed_collectors.read_winrm(profile, target, use_http=True)
                    outcome["transport"] = "winrm-http"
            elif profile.transport == "rpc":
                address = ip_address(candidate["asset"])
                if address.version != 4 or not any(address in network for network in networks):
                    return {**outcome, "status": "untrusted"}, None, profile
                if profile._rpc_targets and profile._rpc_targets.get(candidate["asset"]) != candidate.get("computer"):
                    return {**outcome, "status": "untrusted"}, None, profile
                if profile._rpc_profiles:
                    binding = profile._rpc_profiles.get(candidate["asset"])
                    if not binding:
                        return {**outcome, "status": "untrusted"}, None, profile
                    username, account = binding
                    profile = profile.model_copy(update={"username": username})
                    profile._audit_account = account
                rpc_profile = profile
                ssh_binding = profile._rpc_ssh.get(candidate["asset"])
                if ssh_binding and ssh_binding[2]:
                    ssh_name, ssh_profile, _ = ssh_binding
                    ssh_target = {**target, "hostname": ssh_name}
                    status, raw, detail = managed_collectors.read_enrolled_ssh(profile, ssh_profile, target, ssh_target)
                    outcome["ssh_status"] = status
                    if detail:
                        outcome["detail"] = detail
                    if status not in ("unavailable", "denied"):
                        outcome["transport"] = "ssh"
                        target, profile = ssh_target, ssh_profile
                if profile._rpc_targets and outcome["transport"] != "ssh":
                    status, raw = managed_collectors.read_winrm(profile, target, workgroup=True)
                    outcome["winrm_status"] = status
                    if status not in ("unavailable", "denied"):
                        outcome["transport"] = "winrm"
                        local_https = True
                if not local_https and ssh_binding and not ssh_binding[2]:
                    ssh_name, ssh_profile, _ = ssh_binding
                    ssh_target = {**target, "hostname": ssh_name}
                    status, raw = managed_collectors.read_ssh(ssh_profile, ssh_target, platform)
                    outcome["ssh_status"] = status
                    if status not in ("unavailable", "denied"):
                        outcome["transport"] = "ssh"
                        target, profile = ssh_target, ssh_profile
                if not local_https and outcome["transport"] != "ssh":
                    status, raw = managed_collectors.read_rpc(profile, target)
            else:
                status, raw = managed_collectors.read_ssh(profile, target, platform)
            outcome["status"] = status
            if status == "unavailable":
                continue
            if raw is None:
                return outcome, None, profile
            report = (windows_report(raw, file_walk_scope=None if outcome["transport"] == "rpc" else file_walk_scope,
                                     file_walk_previous=file_walk_previous, rpc=outcome["transport"] == "rpc")
                      if platform == "windows" else linux_report(raw))
            if rpc_route:
                if not RPC_HOST.fullmatch(report["host"]) or (candidate.get("computer") and
                        report["host"].casefold() != candidate["computer"].casefold()):
                    return {**outcome, "status": "untrusted"}, None, profile
                outcome["hostname"] = report["host"]
            if outcome["transport"] == "rpc":
                report["audit"]["ports"] = windows_audit.describe_ports(report["audit"]["sections"],
                                                                       candidate["asset"], probe=False)
            if rpc_profile and (folders := rpc_profile._rpc_smb.get(candidate["asset"])):
                try:
                    report["smb_file_search"] = managed_collectors.read_smb_file_search(
                        rpc_profile, candidate["asset"], candidate["computer"], folders)
                except (Error, CatalogError, OSError):
                    report["smb_file_search"] = {"status": "failed", "folders": []}
                if outcome["transport"] != "rpc":
                    supplement_wmi_registry(report, rpc_profile, candidate)
            if platform == "windows" and outcome["transport"] != "rpc" and "software_coverage" in report:
                if local_https or outcome["transport"] == "winrm-http":
                    def read_facts(script):
                        return (managed_collectors.read_winrm(profile, target, script=script, workgroup=True)
                                if local_https else managed_collectors.read_winrm(profile, target, script=script, use_http=True))

                    report["audit"] = windows_audit.collect_sections(read_facts, candidate["asset"], report["host"],
                                                                     probe_ports=not local_https, inventory=report)
                else:
                    report["audit"] = windows_audit.collect(profile, target, report["host"], inventory=report)
                audit_sections = report["audit"]["sections"]
                if any(item["status"] in ("partial", "unavailable") for item in audit_sections.values()):
                    report["warnings"].append("windows_audit_incomplete")
            if len(report["software"]) > MAX_SOFTWARE:
                report["software"] = report["software"][:MAX_SOFTWARE]
                report["warnings"].append("software_truncated")
                if "software_coverage" in report:
                    files = report["software_coverage"]["files"]
                    files.update(status="partial", limited=True, records_limited=True,
                                 records=sum(len(row["evidence"]) for row in report["software"] if row["kind"] == "file"))
            if platform == "linux":
                assess_linux(report, linux_profiles)
            report["collection"] = inventory_receipt(report, outcome["transport"])
            outcome["status"] = "partial" if report["warnings"] else "complete"
            if source := collector_address(candidate):
                outcome["collector"] = source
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


def snapshot_list_rows(rows):
    """Keep receipt time separate from the original measurement on both list pages."""
    result = []
    for source in rows:
        row = source.copy()
        stamp = row.pop("facts_captured_at")
        remainder = row.pop("facts_submicro_ns")
        row["facts_at_iso"] = (snapshot_time.facts_at_iso(stamp, remainder)
                              if row.get("origin_snapshot_id") is None else None)
        result.append(row)
    return result


def store_batch(db, operation, result, batch, catalog=None, topology=None, bdu_cards=(), *, origin=None):
    # Reject a malformed envelope before mutating outcomes or inserting any member of the batch.
    batch = tuple(batch)
    for _, report, _ in batch:
        if report is not None:
            snapshot_storage.validate_report(report)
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
            role = report.get("role")
            captured, submicro_ns = snapshot_time.storage_time(report.get("facts_captured_at"))
            saved = db.execute("""
                INSERT INTO managed_inventory_snapshots
                    (project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256,
                     origin_snapshot_id, device_role, dns_name, netbios_name, facts_captured_at, facts_submicro_ns)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
            """, (operation["project_id"], operation["id"], outcome["asset"], outcome["hostname"], outcome["platform"],
                  outcome["transport"], profile.username, Jsonb(stored), digest, origin,
                  role if role in ("workstation", "server") else None,
                  report.get("node_identity", {}).get("dns_name") or None,
                  report.get("node_identity", {}).get("netbios_name") or None,
                  captured, submicro_ns)).fetchone()
            # Только первичный сбор данных агентом владеет квитанцией этой операции.
            if outcome["transport"] == "agent" and origin is None:
                db.execute("""
                    UPDATE endpoint_collection_requests SET status = 'consumed', snapshot = NULL, snapshot_sha256 = NULL
                    WHERE id = %s AND project_id = %s AND operation_id = %s AND status = 'ready'
                """, (profile.agent_request, operation["project_id"], operation["id"]))
            outcome["report"] = str(saved["id"])
            result["received"] += 1
        result["outcomes"].append(outcome)


def checkpoint(db, operation, result):
    db.execute("UPDATE server_operations SET result = %s WHERE id = %s AND status = 'running'",
               (Jsonb({"managed_inventory": result}), operation["id"]))


def collect_with_agent(operation, candidate, profiles, networks, linux_profiles, *, agent_only=False, **options):
    from . import endpoint_agents

    agent_status = None
    eligible = [candidate["platform"]] if agent_only else []
    if all(any(ip_address(address) in network for network in networks) for address in candidate["addresses"]):
        for platform, profile in profiles.items():
            allowed = (not profile._rpc_targets or profile._rpc_targets.get(candidate["asset"]) == candidate.get("computer")
                       if profile.transport == "rpc" else profile.covers(candidate["hostname"]))
            if allowed and profile.file_roots:
                agent_status = "file_scope"
            elif allowed:
                eligible.append(platform)
    if eligible:
        try:
            agent_status, result = endpoint_agents.collect(operation, candidate, eligible)
            if result is not None:
                outcome, report, _ = result
                if outcome["platform"] == "linux":
                    assess_linux(report, linux_profiles)
                    if report["warnings"]:
                        outcome["status"] = "partial"
                return result
        except (Error, CatalogError):
            agent_status = "offline"
    if agent_only:
        return ({**candidate, "status": "unavailable", "transport": "agent",
                 "agent_status": agent_status or "offline"}, None, None)
    outcome, report, profile = collect_host(candidate, profiles, networks, linux_profiles, **options)
    if agent_status and outcome.get("platform") in profiles:
        outcome["agent_status"] = agent_status
    return outcome, report, profile


def project_result(operation, actor, task):
    from . import bdu_assessment, snapshot_supplement

    project = operation["project_id"]
    group = groups_for(project).get(task.get("inventory_group"))
    if group is None:
        raise CatalogError("Группа сетевой инвентаризации больше недоступна.")
    group_scope = group_fingerprint(group)
    if "inventory_group_sha256" in task and task["inventory_group_sha256"] != group_scope:
        raise CatalogError("Настройки группы изменились после постановки задания в очередь. Запустите задание повторно.")
    first, last = validate_scope(group, task["scope"], task["platform"])
    profiles = group.profiles(task["platform"])
    windows_profile = profiles.get("windows")
    rpc = windows_profile is not None and windows_profile.transport == "rpc"
    discovery_range = rpc and not windows_profile._rpc_targets and first != last
    snapshot_storage.load_key()
    range_size = len(windows_profile._rpc_targets) if first is None else int(last) - int(first) + 1
    result = dict(group=group.name, phase="discovery", range_size=range_size,
                  checked=0, scheduled=0, discovered=0, received=0, outcomes=[], window_closed=False,
                  discovery=("RPC/WinRM · утверждённый реестр" if windows_profile._rpc_targets else
                             "DNS + RPC · заданная учётная запись" if discovery_range else "RPC · заданный IP")
                  if rpc else "AD · LDAPS + DNS" if group.directory else (
                      "VMware DHCP" if group.vmware_leases else "DNS" if profiles else "Настроенные сервисы"),
                  services=[], collection_protocol=managed_collectors.INVENTORY_PROTOCOL)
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
        source = {"transport": "ldaps", "status": "unavailable", "attempts": []}
        result["directory_source"] = source
        try:
            directory = set(managed_services.read("directory", group.directory, attempts=source["attempts"]))
            source.update(status="complete", names=len(directory))
        except subprocess.TimeoutExpired:
            source["status"] = "timeout"
        except (CatalogError, OSError):
            pass
        if directory is None and not rpc:
            # Для использования учётных данных узла требуется членство в каталоге.
            directory = set()
            source["detail"] = "Для входа на узлы требуется подтверждение из каталога AD."
        with connect() as db:
            if not check_job(db, operation, actor):
                return {"managed_inventory": {**result, "phase": "done", "window_closed": True}}
    if group.agent_only:
        with connect() as db:
            rows = db.execute("""
                SELECT host(asset) AS asset, hostname, platform FROM endpoint_collectors
                WHERE project_id = %s AND asset BETWEEN %s AND %s AND enabled
                  AND (%s = 'any' OR platform = %s)
                ORDER BY asset
            """, (project, first, last, task["platform"], task["platform"])).fetchall()
        found = {"checked": len(rows), "scheduled": len(rows),
                 "hosts": [{**row, "addresses": [row["asset"]]} for row in rows]}
        result["discovery"] = "Зарегистрированные агенты"
    elif rpc:
        if windows_profile._rpc_targets:
            targets = rpc_targets_in_scope(windows_profile, first, last)
            found = {"scheduled": len(targets), "hosts": [{"asset": asset, "hostname": computer or asset,
                                                            "computer": computer, "addresses": [asset]}
                                                           for asset, computer in targets.items()]}
        elif discovery_range:
            discovered = discover(first, last, {}, names_only=True)
            found = {**discovered, "hosts": [{**host, "computer": host.get("computer", ""),
                                               "addresses": host.get("addresses", [host["asset"]])}
                                              for host in discovered["hosts"]]}
        else:
            asset = str(first)
            computer = rpc_computer(asset)
            found = {"scheduled": 1, "hosts": [{"asset": asset, "hostname": computer or asset,
                                                "computer": computer, "addresses": [asset]}]}
    elif group.vmware_leases:
        found = discover_vmware(group.vmware_leases, first, last, next(iter(profiles.values())))
    elif profiles:
        found = discover(first, last, profiles)
    else:
        found = {"hosts": []}
    candidates = {}
    for host in found.pop("hosts"):
        if not rpc and directory is not None and host["hostname"] not in directory:
            continue
        # Регистрации агентов и цели RPC различают узлы по адресу.
        key = host["asset"] if rpc or group.agent_only else host["hostname"]
        candidates.setdefault(key, host)
    hosts = list(candidates.values())
    observed = [] if rpc else [{"asset": host["asset"], "hostname": host["hostname"]} for host in hosts]
    result.update(found, phase="collecting", discovered=len(observed), hosts=observed)
    with connect() as db:
        checkpoint(db, operation, result)
    networks = tuple(map(ip_network, group.networks))
    workers = int(task["parallelism"])
    topology = {"scope": task["scope"] or "Все узлы утверждённого реестра", "method": result["discovery"],
                "discovered": len(observed), "hosts": [{"address": h["asset"], "hostname": h["hostname"]}
                                                       for h in observed[:64]]}
    assessed_names = set()
    records = {}
    bdu_names = set()
    bdu_cards = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0, len(hosts), workers):
            targets = hosts[offset:offset + workers]
            with connect() as db:
                if not check_job(db, operation, actor):
                    result["window_closed"] = True
                    break
                prior = {host["asset"]: file_inventory.previous_pass(db, operation, host, group_scope)
                         for host in targets if windows_profile and not windows_profile.file_roots
                         and (rpc or windows_profile.covers(host["hostname"]))}
            if rpc and windows_profile._rpc_targets:
                current = groups_for(project).get(group.id)
                if not current or group_fingerprint(current) != group_scope:
                    raise CatalogError("Допуск RPC изменился во время аудита. Сохраните группу и запустите задание заново.")
            futures = [pool.submit(collect_with_agent, operation, host, profiles, networks, group.linux_oval,
                                   agent_only=group.agent_only,
                                   file_walk_scope=group_scope if host["asset"] in prior else None,
                                   file_walk_previous=prior.get(host["asset"])) for host in targets]
            batch = [future.result() for future in futures]
            for (outcome, report, _), target in zip(batch, targets, strict=True):
                if not report or outcome["platform"] != "windows" or not snapshot_supplement.missing_sections(report):
                    continue
                try:
                    with connect() as db:
                        sources = snapshot_supplement.stored_sources(db, project, outcome["asset"])
                except Error:
                    snapshot_supplement.fill(report, outcome, target["hostname"], (), read_warning=True)
                else:
                    snapshot_supplement.fill(report, outcome, target["hostname"], sources)
            if rpc:
                if not discovery_range:
                    result["checked"] += len(batch)
                for outcome, report, _ in batch:
                    if report is not None:
                        result["hosts"].append({"asset": outcome["asset"], "hostname": outcome["hostname"]})
                        topology["hosts"].append({"address": outcome["asset"], "hostname": outcome["hostname"]})
                result["discovered"] = topology["discovered"] = len(result["hosts"])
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
                # Фиксировать прогресс и ссылки на снимки вместе с самими снимками.
                checkpoint(db, operation, result)
    for service in group.services:
        if result["window_closed"]:
            break
        if first is None and (not rpc or str(service.asset) not in windows_profile._rpc_targets):
            continue
        if first is not None and (service.asset.version != first.version or not first <= service.asset <= last):
            continue
        with connect() as db:
            if not check_job(db, operation, actor):
                result["window_closed"] = True
                break
        item = {"asset": str(service.asset), "kind": service.kind, "status": "complete", "attempts": []}
        try:
            item.update(managed_services.read("service", service, attempts=item["attempts"]))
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
        if not report.get("facts_captured_at"):
            report["facts_time_source"] = "received"
            report["facts_captured_at"] = row["captured_at"].astimezone(timezone.utc).isoformat()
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


def latest_hosts(db, project, *, include_offline=True):
    return db.execute("""
        SELECT DISTINCT ON (asset) id, host(asset) AS address, hostname,
               coalesce(device_role, report->>'role') AS role, captured_at,
               min(captured_at) OVER (PARTITION BY asset) AS first_seen
        FROM managed_inventory_snapshots WHERE project_id = %s AND origin_snapshot_id IS NULL
          AND (%s OR transport <> 'offline')
        ORDER BY asset, (transport = 'offline'), captured_at DESC, id DESC
    """, (project, include_offline)).fetchall()


if __name__ == "__main__":
    dns_child()
