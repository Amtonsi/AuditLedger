"""Прямой TLS-канал для тех же запросов к зарегистрированным агентам, которые обслуживаются по HTTPS."""

import logging
import socket
import socketserver
import ssl
import sys
from struct import Struct
from threading import BoundedSemaphore, Thread
from time import monotonic
from uuid import UUID

from fastapi import HTTPException

from . import endpoint_agents, folder_snapshots, server_certificates
from .model import canonical
from .sources.base import CatalogError, json_document


PROTOCOL = "auditledger-agent/1"
LENGTH = Struct("!I")
MAX_HEADER = 4096
MAX_CONNECTIONS = 4
log = logging.getLogger(__name__)


def read_exact(connection, size, deadline):
    data = bytearray(size)
    remaining = memoryview(data)
    while remaining:
        seconds = deadline - monotonic()
        if seconds <= 0:
            raise TimeoutError("Timed out reading the agent frame.")
        connection.settimeout(min(10, seconds))
        count = connection.recv_into(remaining)
        if not count:
            raise EOFError("Incomplete agent frame.")
        remaining = remaining[count:]
    return bytes(data)


def process_request(connection):
    deadline = monotonic() + 60
    length, = LENGTH.unpack(read_exact(connection, LENGTH.size, deadline))
    if not 1 <= length <= MAX_HEADER:
        raise HTTPException(400)
    frame = json_document(read_exact(connection, length, deadline))
    if (not isinstance(frame, dict) or frame.get("protocol") != PROTOCOL
            or not isinstance(frame.get("authorization"), str)):
        raise HTTPException(400)
    agent = endpoint_agents.authenticate_header(frame["authorization"])
    operation = frame.get("operation")
    size = frame.get("size", 0)
    if type(size) is not int or size < 0:
        raise HTTPException(400)
    if operation == "poll" and not size:
        return endpoint_agents.lease(agent, file_walk=frame.get("file_walk") is True)
    receipt = frame.get("receipt")
    if operation != "result" or not size or not isinstance(receipt, str) or len(receipt) != 36:
        raise HTTPException(400)
    if size > folder_snapshots.MAX_BYTES:
        raise HTTPException(413)
    try:
        request_id = UUID(receipt)
    except ValueError:
        raise HTTPException(400) from None
    return endpoint_agents.accept(agent, request_id, read_exact(connection, size, deadline), channel="tls")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        with self.server.tls.wrap_socket(self.request, server_side=True) as connection:
            try:
                response = {"status": 200, "reply": process_request(connection)}
            except HTTPException as error:
                response = {"status": error.status_code}
            except CatalogError:
                response = {"status": 400}
            except endpoint_agents.RETRYABLE_DATABASE_ERRORS:
                response = {"status": 503}
            packet = canonical(response)
            connection.settimeout(10)
            connection.sendall(LENGTH.pack(len(packet)) + packet)


class Listener(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, ip, port, cert, key):
        self.address_family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        self.slots = BoundedSemaphore(MAX_CONNECTIONS)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(cert, key)
        self.tls.set_servername_callback(server_certificates.use_current_context)
        super().__init__((str(ip), port), Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Содержимое кадров, включая учётные данные первичной регистрации, нельзя записывать в журнал.
        failure = sys.exception()
        level = logging.DEBUG if isinstance(failure, (OSError, EOFError)) else logging.ERROR
        log.log(level, "Agent TLS request ended without a response (%s).", type(failure).__name__)


def serve_in_thread(stack, ip, port, cert, key):
    listener = stack.enter_context(Listener(ip, port, cert, key))
    thread = Thread(target=listener.serve_forever, name="agent-tls-fallback", daemon=True)
    thread.start()
    stack.callback(thread.join, 5)
    stack.callback(listener.shutdown)
    bound_port = listener.server_address[1]
    log.info("AuditLedger agent TLS listener active on %s:%d", ip, bound_port)
    return bound_port
