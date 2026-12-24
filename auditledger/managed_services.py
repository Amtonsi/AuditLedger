"""Обнаружение каталогов в режиме только для чтения и явно настроенных метаданных служб."""

import asyncio
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, IPvAnyAddress, StringConstraints, model_validator

from . import managed_collectors, node_sources
from .model import StrictModel, canonical
from .sources.base import CatalogError


DNS_NAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DIRECTORY_LIMIT = 20_000
SNMP_FIELDS = {".1.3.6.1.2.1.1.1.0": "description", ".1.3.6.1.2.1.1.2.0": "object_id",
               ".1.3.6.1.2.1.1.3.0": "uptime", ".1.3.6.1.2.1.1.5.0": "name"}
SNMP_COMMUNITY_MODELS = {"snmpv1": 0, "snmpv2c": 1}
SERVICE_TIMEOUT_EXIT = 2
DSN = Annotated[str, StringConstraints(min_length=1, max_length=32, pattern=r"^[a-zA-Z0-9_. -]+$")]
DirectoryHost = Annotated[str, StringConstraints(to_lower=True, max_length=253)]


class Directory(StrictModel):
    hostname: DirectoryHost
    port: int = Field(default=636, ge=1, le=65535)
    base_dn: Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f]+$")]
    username: Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f]+$")]
    password_file: node_sources.LocalPath
    ca_file: node_sources.LocalPath | None = None
    fallback_hosts: list[DirectoryHost] = Field(default_factory=list, max_length=2)

    @model_validator(mode="after")
    def validate_directory(self):
        names = [self.hostname, *self.fallback_hosts]
        if not all(DNS_NAME.fullmatch(name) for name in names) or len(set(names)) != len(names):
            raise ValueError("LDAPS requires a DNS hostname")
        if any(not Path(path).is_absolute() for path in (self.password_file, self.ca_file) if path):
            raise ValueError("Expected absolute LDAPS paths")
        return self


class Service(StrictModel):
    kind: Literal["telnet", "odbc", "snmpv1", "snmpv2c", "snmpv3"]
    asset: IPvAnyAddress
    port: int | None = Field(default=None, ge=1, le=65535)
    dsn: DSN | None = None
    fallback_dsns: list[DSN] = Field(default_factory=list, max_length=2)
    snmp_user: Annotated[str, StringConstraints(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")] | None = None
    snmp_config_dir: node_sources.LocalPath | None = None
    snmp_community_file: node_sources.LocalPath | None = None

    @model_validator(mode="after")
    def validate_target(self):
        if (self.kind == "odbc") != bool(self.dsn) or (self.kind == "odbc" and self.port is not None):
            raise ValueError("ODBC requires a system DSN without an explicit port")
        if self.fallback_dsns and (self.kind != "odbc" or any(not name.strip() for name in self.fallback_dsns)
                or len({name.casefold() for name in (self.dsn, *self.fallback_dsns)}) != 1 + len(self.fallback_dsns)):
            raise ValueError("ODBC fallbacks require separate system DSN names")
        if self.kind == "snmpv3":
            if (not self.snmp_user or not self.snmp_config_dir or not Path(self.snmp_config_dir).is_absolute()
                    or any(char in self.snmp_config_dir for char in (";", "\r", "\n"))):
                raise ValueError("SNMPv3 requires a username and an absolute restricted configuration directory")
        elif self.snmp_user or self.snmp_config_dir:
            raise ValueError("SNMP credentials belong only to an SNMPv3 service")
        if self.kind in SNMP_COMMUNITY_MODELS:
            if not self.snmp_community_file:
                raise ValueError("SNMPv1/v2c requires a community file")
            path = Path(self.snmp_community_file)
            if not path.is_absolute() or path.drive.startswith("\\"):
                raise ValueError("SNMPv1/v2c requires an absolute local community file")
        elif self.snmp_community_file:
            raise ValueError("Community files belong only to SNMPv1/v2c services")
        if self.asset.is_multicast or self.asset.is_unspecified or self.asset.is_link_local:
            raise ValueError("Expected a unicast service address")
        return self


def directory_hosts(config):
    from ldap3 import NONE, SUBTREE, Connection, Server, Tls

    with open(config.password_file, "rb") as stream:
        secret = stream.read(4097)
    if not 0 < len(secret) <= 4096 or not (password := secret.decode("utf-8-sig").rstrip("\r\n")):
        raise CatalogError("Файл пароля LDAPS недоступен или имеет неверный формат.")
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=config.ca_file,
              sni=config.hostname, valid_names=[config.hostname])
    server = Server(config.hostname, port=config.port, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=5)
    search_filter = "(&(objectCategory=computer)(dNSHostName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
    names = set()
    with Connection(server, user=config.username, password=password, read_only=True, auto_referrals=False,
                    raise_exceptions=True, receive_timeout=8) as connection:
        cookie = None
        for _ in range(40):
            connection.search(config.base_dn, search_filter, search_scope=SUBTREE, attributes=["dNSHostName"],
                              paged_size=500, paged_criticality=True, paged_cookie=cookie, time_limit=8)
            for entry in connection.response:
                if entry["type"] != "searchResEntry":
                    continue
                value = entry["attributes"].get("dNSHostName", [])
                values = value if isinstance(value, list) else [value]
                names.update(host for value in values if isinstance(value, str)
                             and DNS_NAME.fullmatch(host := value.rstrip(".").lower()))
            cookie = connection.result["controls"]["1.2.840.113556.1.4.319"]["value"]["cookie"]
            if not cookie:
                return sorted(names)
    raise CatalogError(f"Подразделение AD содержит более {DIRECTORY_LIMIT} объектов. Уточните DN поиска.")


def telnet_metadata(config):
    address, port = str(config.asset), config.port or 23
    with socket.create_connection((address, port), timeout=4) as sock:
        try:
            banner = sock.recv(1024)
        except TimeoutError:
            banner = b""
    # Согласования IAC — это управляющие байты. Этот слушатель никогда не пишет в сокет.
    banner = re.sub(rb"\xff[\xfb-\xfe].", b"", banner)
    printable = "".join(chr(value) if 32 <= value <= 126 else " " for value in banner)
    return {"port": port, "banner": " ".join(printable.split())[:240]}


def odbc_metadata(config):
    import pyodbc

    pyodbc.pooling = False
    connection = pyodbc.connect(f"DSN={{{config.dsn}}};", readonly=True, timeout=5)
    try:
        return {name: str(connection.getinfo(code))[:240] for name, code in
                (("product", pyodbc.SQL_DBMS_NAME), ("version", pyodbc.SQL_DBMS_VER))}
    finally:
        connection.close()


def snmp_metadata(config):
    executable = shutil.which("snmpget")
    directory = Path(config.snmp_config_dir)
    if not executable or not (directory / "snmp.conf").is_file():
        raise CatalogError("Для SNMPv3 нужны Net-SNMP и каталог с snmp.conf.")
    port = config.port or 161
    address = f"udp:{config.asset}:{port}" if config.asset.version == 4 else f"udp6:[{config.asset}]:{port}"
    # Запрашивать фиксированный набор скалярных значений MIB-II по аутентифицированному и зашифрованному SNMPv3.
    status, output, _ = managed_collectors.bounded_command(
        [executable, "-v", "3", "-l", "authPriv", "-u", config.snmp_user, "-a", "SHA-256", "-x", "AES",
         "-t", "2", "-r", "1", "-On", "-OQ", address, *SNMP_FIELDS],
        timeout=8, extra_env={"SNMPCONFPATH": str(directory), "MIBS": ""},
    )
    if status:
        raise CatalogError("Устройство не вернуло метаданные через SNMPv3.")
    facts = {}
    for line in output.decode("utf-8", errors="replace").splitlines():
        oid, separator, raw = line.partition("=")
        value = "".join(char for char in raw.strip().strip('"') if char.isprintable())
        if (separator and (field := SNMP_FIELDS.get(oid.strip())) and value
                and not value.lower().startswith(("no such", "end of mib"))):
            facts[field] = value[:512]
    if not facts:
        raise CatalogError("Ответ SNMPv3 не содержит системных метаданных.")
    return {"port": port, "facts": facts, "status": "complete" if len(facts) == len(SNMP_FIELDS) else "partial"}


def snmp_community_metadata(config):
    with Path(config.snmp_community_file).open("rb") as stream:
        community = stream.read(258).rstrip(b"\r\n")
    if not 0 < len(community) <= 255 or any(char in community for char in (b"\x00", b"\r", b"\n")):
        raise CatalogError("Файл community SNMP должен содержать одну строку.")
    return asyncio.run(read_snmp_system(config, community))


async def read_snmp_system(config, community):
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData, ContextData, ObjectIdentity, ObjectType, SnmpEngine,
        Udp6TransportTarget, UdpTransportTarget, get_cmd,
    )
    from pysnmp.proto import errind, rfc1905

    model = SNMP_COMMUNITY_MODELS[config.kind]
    port = config.port or 161
    transport = UdpTransportTarget if config.asset.version == 4 else Udp6TransportTarget
    target = await transport.create((str(config.asset), port), timeout=2, retries=1)
    auth = CommunityData(community, mpModel=model)
    # В v1 один неизвестный OID отклоняет весь GET, поэтому запрашивать каждый скаляр отдельно.
    requests = [(oid,) for oid in SNMP_FIELDS] if model == 0 else [tuple(SNMP_FIELDS)]
    with SnmpEngine() as engine:
        responses = await asyncio.gather(*(get_cmd(
            engine, auth, target, ContextData(), *(ObjectType(ObjectIdentity(oid[1:])) for oid in oids),
            lookupMib=False,
        ) for oids in requests))

    facts = {}
    timeouts = 0
    for requested, (error, status, _, bindings) in zip(requests, responses, strict=True):
        if isinstance(error, errind.RequestTimedOut):
            timeouts += 1
        if error or status:
            continue
        for oid, value in bindings:
            name = "." + oid.prettyPrint().lstrip(".")
            if name in requested and not isinstance(value, (rfc1905.NoSuchObject, rfc1905.NoSuchInstance, rfc1905.EndOfMibView)):
                text = "".join(char for char in value.prettyPrint() if char.isprintable()).strip()
                if text:
                    facts[SNMP_FIELDS[name]] = text[:512]
    if not facts:
        if timeouts == len(requests):
            raise TimeoutError("Истекло время ожидания ответа SNMP.")
        raise CatalogError("Ответ SNMP не содержит системных метаданных.")
    return {"port": port, "facts": facts, "status": "complete" if len(facts) == len(SNMP_FIELDS) else "partial"}


def read(action, config, *, attempts=None):
    proc = [sys.executable, "-m", "auditledger.managed_services", action]
    field = "hostname" if action == "directory" else "dsn"
    candidates = [config]
    if action == "directory":
        candidates.extend(config.model_copy(update={field: name, "fallback_hosts": []}) for name in config.fallback_hosts)
    elif config.kind == "odbc":
        candidates.extend(config.model_copy(update={field: name, "fallback_dsns": []}) for name in config.fallback_dsns)
    statuses = []
    for candidate in candidates:
        record = {"endpoint": getattr(candidate, field) or str(candidate.asset), "status": "unavailable"}
        try:
            status, output, _ = managed_collectors.bounded_command(proc, canonical(candidate.model_dump(mode="json")),
                                                                 timeout=45 if action == "directory" else 12)
            if status == 0:
                result = json.loads(output)
                record["status"] = "complete"
                if action == "service" and result.get("status") == "partial":
                    record["status"] = "partial"
                return result
            if status == SERVICE_TIMEOUT_EXIT:
                record["status"] = "timeout"
        except subprocess.TimeoutExpired:
            record["status"] = "timeout"
        except (CatalogError, OSError, ValueError):
            pass
        finally:
            statuses.append(record["status"])
            if attempts is not None:
                attempts.append(record)
    if statuses and all(status == "timeout" for status in statuses):
        raise subprocess.TimeoutExpired("inventory source", 45 if action == "directory" else 12)
    raise CatalogError("Не удалось прочитать каталог AD через LDAPS." if action == "directory"
                       else "Метаданные сервиса недоступны.")


if __name__ == "__main__":
    action = sys.argv[1]
    try:
        if action == "directory":
            result = directory_hosts(Directory.model_validate(json.load(sys.stdin)))
        else:
            config = Service.model_validate(json.load(sys.stdin))
            collectors = {"telnet": telnet_metadata, "odbc": odbc_metadata, "snmpv3": snmp_metadata,
                          "snmpv1": snmp_community_metadata, "snmpv2c": snmp_community_metadata}
            result = collectors[config.kind](config)
        sys.stdout.buffer.write(canonical(result))
    except TimeoutError:
        sys.exit(SERVICE_TIMEOUT_EXIT)
    except Exception:
        # Диагностика драйверов может содержать строки подключения. Возвращать рабочему процессу общую ошибку.
        sys.exit(1)
