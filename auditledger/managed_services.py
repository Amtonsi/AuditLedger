"""Read-only directory discovery and explicitly configured service metadata."""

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
    kind: Literal["telnet", "odbc", "snmpv3"]
    asset: IPvAnyAddress
    port: int | None = Field(default=None, ge=1, le=65535)
    dsn: DSN | None = None
    fallback_dsns: list[DSN] = Field(default_factory=list, max_length=2)
    snmp_user: Annotated[str, StringConstraints(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")] | None = None
    snmp_config_dir: node_sources.LocalPath | None = None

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
    # IAC negotiations are control bytes. This listener never writes to the socket.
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
    # Query a fixed set of scalar MIB-II values over authenticated, encrypted SNMPv3.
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
                return result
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
            result = {"telnet": telnet_metadata, "odbc": odbc_metadata, "snmpv3": snmp_metadata}[config.kind](config)
        sys.stdout.buffer.write(canonical(result))
    except Exception:
        # Driver diagnostics can contain connection strings. Return a generic failure to the worker.
        sys.exit(1)
