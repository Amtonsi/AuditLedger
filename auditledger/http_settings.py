"""Listen on loopback by default and require TLS for explicit network endpoints."""

import ipaddress
import os
import re


DEFAULT_ADDRESS = "127.0.0.1:8080"
DEFAULT_WORKER_ADDRESS = "127.0.0.1:8081"
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def listener(address):
    host, port = address.rsplit(":", 1)
    ip = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    port = int(port)
    if not 1 <= port <= 65535 or ip.is_unspecified or ip.is_multicast or "%" in str(ip):
        raise ValueError("Укажите конкретный IP-адрес и порт сервера.")
    return ip, port


def certificate_files():
    cert = os.getenv("AUDIT_TLS_CERT_FILE")
    key = os.getenv("AUDIT_TLS_KEY_FILE")
    if bool(cert) != bool(key):
        raise ValueError("Укажите и AUDIT_TLS_CERT_FILE, и AUDIT_TLS_KEY_FILE.")
    return cert, key


def worker_listener():
    ip, port = listener(os.getenv("AUDIT_WORKER_ADDR", DEFAULT_WORKER_ADDRESS))
    if str(ip) not in ("127.0.0.1", "::1"):
        raise ValueError("API исполнителя обслуживается только на 127.0.0.1 или ::1.")
    return ip, port


def allowed_hosts():
    cert, _ = certificate_files()
    ip, _ = listener(os.getenv("AUDIT_HTTP_ADDR", DEFAULT_ADDRESS))
    if not cert and not ip.is_loopback:
        raise ValueError("Для сетевого адреса AuditLedger требуется сертификат TLS.")
    hosts = set(LOCAL_HOSTS)
    hosts.add(f"[{ip}]" if ip.version == 6 else str(ip))
    name = os.getenv("AUDIT_HTTP_SERVER_NAME", "").lower()
    if name:
        if not cert or len(name) > 253 or not all(DNS_LABEL.fullmatch(label) for label in name.split(".")):
            raise ValueError("AUDIT_HTTP_SERVER_NAME требует TLS и точного DNS-имени сервера.")
        hosts.add(name)
    return sorted(hosts)
