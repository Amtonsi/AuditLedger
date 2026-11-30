"""Read-only directory discovery and explicitly configured service metadata."""

import json
import re
import socket
import ssl
import sys
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, IPvAnyAddress, StringConstraints, model_validator

from . import managed_collectors, node_sources
from .model import StrictModel, canonical
from .sources.base import CatalogError


DNS_NAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DIRECTORY_LIMIT = 20_000


class Directory(StrictModel):
    hostname: Annotated[str, StringConstraints(to_lower=True, max_length=253)]
    port: int = Field(default=636, ge=1, le=65535)
    base_dn: Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f]+$")]
    username: Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f]+$")]
    password_file: node_sources.LocalPath
    ca_file: node_sources.LocalPath | None = None

    @model_validator(mode="after")
    def validate_directory(self):
        if not DNS_NAME.fullmatch(self.hostname):
            raise ValueError("LDAPS requires a DNS hostname")
        if any(not Path(path).is_absolute() for path in (self.password_file, self.ca_file) if path):
            raise ValueError("Expected absolute LDAPS paths")
        return self


class Service(StrictModel):
    kind: Literal["telnet", "odbc"]
    asset: IPvAnyAddress
    port: int | None = Field(default=None, ge=1, le=65535)
    dsn: Annotated[str, StringConstraints(min_length=1, max_length=32, pattern=r"^[a-zA-Z0-9_. -]+$")] | None = None

    @model_validator(mode="after")
    def validate_target(self):
        if (self.kind == "odbc") != bool(self.dsn) or (self.kind == "odbc" and self.port is not None):
            raise ValueError("ODBC requires a system DSN; Telnet accepts only a port")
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


def read(action, config):
    proc = [sys.executable, "-m", "auditledger.managed_services", action]
    status, output, _ = managed_collectors.bounded_command(proc, canonical(config.model_dump(mode="json")),
                                                           timeout=45 if action == "directory" else 12)
    if status != 0:
        raise CatalogError("Не удалось прочитать каталог AD через LDAPS." if action == "directory"
                           else "Метаданные сервиса недоступны.")
    return json.loads(output)


if __name__ == "__main__":
    action = sys.argv[1]
    try:
        if action == "directory":
            result = directory_hosts(Directory.model_validate(json.load(sys.stdin)))
        else:
            config = Service.model_validate(json.load(sys.stdin))
            result = telnet_metadata(config) if config.kind == "telnet" else odbc_metadata(config)
        sys.stdout.buffer.write(canonical(result))
    except Exception:
        # Driver diagnostics can contain connection strings. Return a generic failure to the worker.
        sys.exit(1)
