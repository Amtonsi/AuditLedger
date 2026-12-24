"""Собирает локальные инвентаризационные данные Linux по запросу зарегистрированного сервера AuditLedger."""

import argparse
import base64
import errno
import gzip
import http.client
import ipaddress
import json
import platform
import socket
import ssl
import struct
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID


MAX_HTTPS_REPLY = 4096
TRANSIENT_STATUS = (502, 503, 504)


class ChannelUnavailable(OSError):
    """Сервер пока не может выполнить этот запрос по каналу."""

    def __init__(self, message, retry_after=0):
        super().__init__(message)
        self.retry_after = retry_after


def https_request(server, context, headers, route, data):
    connection = http.client.HTTPSConnection(server, timeout=15 if route == "poll" else 45, context=context)
    try:
        connection.request("POST", "/api/v1/endpoint-agent/" + route, body=data, headers=headers)
        response = connection.getresponse()
        if response.status in TRANSIENT_STATUS:
            value = response.getheader("Retry-After", "")
            value = value.strip() if isinstance(value, str) else ""
            delay = min(30, int(value)) if 0 < len(value) <= 4 and value.isascii() and value.isdecimal() else 0
            raise ChannelUnavailable("The HTTPS endpoint is temporarily unavailable.", retry_after=delay)
        if response.status != 200:
            raise OSError("HTTP status " + str(response.status))
        payload = response.read(MAX_HTTPS_REPLY + 1)
        if len(payload) > MAX_HTTPS_REPLY:
            raise ValueError("Agent HTTPS response exceeds its size limit.")
        if response.length:
            raise http.client.IncompleteRead(payload, response.length)
        return json.loads(payload)
    finally:
        connection.close()


def read_exact(connection, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Timed out reading the agent TLS response.")
        connection.settimeout(remaining)
        block = connection.recv(size - len(data))
        if not block:
            raise EOFError("Incomplete agent TLS response.")
        data.extend(block)
    return data


def tls_request(server, port, context, headers, route, data):
    operation, _, receipt = route.partition("/")
    frame = {"protocol": "auditledger-agent/1", "authorization": headers["Authorization"],
             "operation": operation, "size": len(data) if data is not None else 0}
    if headers.get("X-AuditLedger-File-Walk") == "1":
        frame["file_walk"] = True
    if receipt:
        frame["receipt"] = receipt
    header = json.dumps(frame, separators=(",", ":")).encode("ascii")
    with socket.create_connection((server, port), timeout=10) as connection:
        with context.wrap_socket(connection, server_hostname=server) as secured:
            secured.settimeout(45)
            secured.sendall(struct.pack("!I", len(header)) + header)
            if data is not None:
                secured.sendall(data)
            deadline = time.monotonic() + 45
            size, = struct.unpack("!I", read_exact(secured, 4, deadline))
            if not 1 <= size <= 131072:
                raise ValueError("Invalid agent TLS response size.")
            response = json.loads(read_exact(secured, size, deadline))
    if response["status"] in TRANSIENT_STATUS:
        raise ChannelUnavailable("The fallback TLS endpoint is temporarily unavailable.")
    if response["status"] != 200:
        raise OSError("Agent TLS status " + str(response["status"]))
    return response["reply"]


def request(server, context, headers, route, data=None, *, fallback_port=None):
    try:
        return https_request(server, context, headers, route, data)
    except (OSError, EOFError, http.client.IncompleteRead) as error:
        # Проверка сертификата TLS и ошибки HTTP-приложения сохраняют исходный результат.
        if fallback_port is None or not temporary_network_failure(error):
            raise
        delay = getattr(error, "retry_after", 0)
    try:
        return tls_request(server, fallback_port, context, headers, route, data)
    except (OSError, EOFError, http.client.IncompleteRead) as error:
        if delay and temporary_network_failure(error):
            raise ChannelUnavailable("The agent channels are temporarily unavailable.",
                                     retry_after=max(delay, getattr(error, "retry_after", 0))) from error
        raise


def temporary_network_failure(error):
    return not isinstance(error, ssl.SSLError) and (
        isinstance(error, (ChannelUnavailable, ConnectionError, TimeoutError, socket.timeout,
                           EOFError, http.client.IncompleteRead))
        or getattr(error, "errno", None) in (errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH)
    )


def upload_snapshot(server, context, headers, receipt, payload, *, fallback_port=None):
    for attempt in range(3):
        try:
            reply = request(server, context, headers, "result/" + receipt, payload, fallback_port=fallback_port)
            if not isinstance(reply, dict) or reply.get("saved") is not True:
                raise ChannelUnavailable("The server did not acknowledge the snapshot.")
            return reply
        except (OSError, EOFError, http.client.IncompleteRead) as error:
            if attempt == 2 or not temporary_network_failure(error):
                raise
            time.sleep(max(2, getattr(error, "retry_after", 0)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server_address", type=ipaddress.ip_address)
    parser.add_argument("--state", type=Path)
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.error("This agent requires Linux.")
    directory = Path(__file__).resolve().parent
    state = args.state or directory
    config = json.loads((state / "agent.json").read_text(encoding="utf-8"))
    if config["platform"] != "linux":
        parser.error("This is not a Linux agent package.")
    server = str(args.server_address)
    fallback_port = config.get("fallback_port")
    if fallback_port is not None and (type(fallback_port) is not int or not 1 <= fallback_port <= 65535
                                      or fallback_port == 443):
        parser.error("Invalid agent TLS fallback port.")
    ca = state / "ca.pem"
    if "server_ca" in config:
        context = ssl.create_default_context(cadata=base64.b64decode(config["server_ca"], validate=True))
    else:
        context = ssl.create_default_context(cafile=str(ca) if ca.is_file() else None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    headers = {"Authorization": "Bearer " + config["id"] + "." + config["credential"],
               "Content-Type": "application/gzip"}
    while True:
        try:
            identifier = request(server, context, headers, "poll", fallback_port=fallback_port)["request"]
            if identifier is not None:
                if not isinstance(identifier, str):
                    raise ValueError("The agent request ID must be a string.")
                identifier = str(UUID(identifier))
                inventory = subprocess.check_output(["/bin/sh", str(directory / "linux_inventory.sh")], timeout=300)
                data = {"format": "auditledger-linux-agent/1", "inventory": inventory.decode("utf-8", errors="replace"),
                        "captured_at": datetime.now(timezone.utc).isoformat()}
                payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
                if len(payload) > 32 * 1024 * 1024:
                    raise ValueError("Snapshot is too large.")
                upload_snapshot(server, context, headers, identifier, gzip.compress(payload), fallback_port=fallback_port)
        except (EOFError, OSError, KeyError, TypeError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as error:
            print("AuditLedger agent request failed (" + type(error).__name__ + ").", flush=True)
        time.sleep(12)


if __name__ == "__main__":
    main()
