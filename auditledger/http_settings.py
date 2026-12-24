"""По умолчанию принимает подключения на loopback и требует TLS для явно заданных сетевых конечных точек."""

import ipaddress
import os
import re

from uvicorn.protocols.http.auto import AutoHTTPProtocol


DEFAULT_ADDRESS = "127.0.0.1:8080"
DEFAULT_WORKER_ADDRESS = "127.0.0.1:8081"
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class ConnectionCleanupProtocol(AutoHTTPProtocol):
    def connection_lost(self, exc):
        try:
            super().connection_lost(exc)
        finally:
            # После сброса Uvicorn может оставить таймер, который всё ещё ссылается на закрытое соединение.
            self._unset_keepalive_if_required()
            if isinstance(exc, ConnectionError):
                # Ошибки сокетов asyncio в Windows могут сохранять закрытый транспорт через свои кадры стека.
                exc.__traceback__ = None


def listener(address):
    host, port = address.rsplit(":", 1)
    ip = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    port = int(port)
    if not 1 <= port <= 65535 or ip.is_unspecified or ip.is_multicast or "%" in str(ip):
        raise ValueError("Укажите конкретный IP-адрес и порт сервера.")
    return ip, port


def certificate_files():
    from . import server_certificates

    cert = os.getenv("AUDIT_TLS_CERT_FILE")
    key = os.getenv("AUDIT_TLS_KEY_FILE")
    if (managed := server_certificates.directory()) and not os.getenv("AUDIT_AGENT_HTTPS_ADDR"):
        if cert or key:
            raise ValueError("Выберите управляемые сертификаты или файлы внешнего TLS.")
        return server_certificates.certificate_files(managed)
    if bool(cert) != bool(key):
        raise ValueError("Укажите и AUDIT_TLS_CERT_FILE, и AUDIT_TLS_KEY_FILE.")
    return cert, key


def worker_listener():
    ip, port = listener(os.getenv("AUDIT_WORKER_ADDR", DEFAULT_WORKER_ADDRESS))
    if str(ip) not in ("127.0.0.1", "::1"):
        raise ValueError("API исполнителя обслуживается только на 127.0.0.1 или ::1.")
    return ip, port


def agent_fallback_port():
    value = os.getenv("AUDIT_AGENT_FALLBACK_PORT", "")
    if not value:
        return None
    if not 1 <= len(value) <= 5 or not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError("Укажите действительный порт в AUDIT_AGENT_FALLBACK_PORT.")
    if not os.getenv("AUDIT_AGENT_HTTPS_ADDR"):
        raise ValueError("Для резервного порта настройте AUDIT_AGENT_HTTPS_ADDR.")
    return int(value)


def allowed_hosts():
    cert, _ = certificate_files()
    ip, _ = listener(os.getenv("AUDIT_HTTP_ADDR", DEFAULT_ADDRESS))
    if not cert and not ip.is_loopback:
        raise ValueError("Для сетевого адреса AuditLedger требуется сертификат TLS.")
    hosts = set(LOCAL_HOSTS)
    hosts.add(f"[{ip}]" if ip.version == 6 else str(ip))
    if agent_address := os.getenv("AUDIT_AGENT_HTTPS_ADDR"):
        agent_ip, _ = listener(agent_address)
        hosts.add(f"[{agent_ip}]" if agent_ip.version == 6 else str(agent_ip))
    name = os.getenv("AUDIT_HTTP_SERVER_NAME", "").lower()
    if name:
        if not cert or len(name) > 253 or not all(DNS_LABEL.fullmatch(label) for label in name.split(".")):
            raise ValueError("AUDIT_HTTP_SERVER_NAME требует TLS и точного DNS-имени сервера.")
        hosts.add(name)
    return sorted(hosts)
