"""Manage the private CA and renewable HTTPS certificate for AuditLedger."""

import os
import ssl
import threading
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


_lock = threading.Lock()
_active_context = None


def directory():
    value = os.getenv("AUDIT_MANAGED_TLS_DIR")
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute():
        raise ValueError("Укажите абсолютный AUDIT_MANAGED_TLS_DIR.")
    return path


def certificate_files(root):
    serial = UUID((root / "active").read_text(encoding="ascii").strip())
    revision = root / str(serial)
    return str(revision / "cert.pem"), str(revision / "key.pem")


def status():
    root = directory()
    if root is None:
        return None
    certificate, _ = certificate_files(root)
    leaf = x509.load_pem_x509_certificate(Path(certificate).read_bytes())
    return {"address": (root / "address").read_text(encoding="ascii"), "expires": leaf.not_valid_after_utc,
            "serial": format(leaf.serial_number, "x")}


def expires_at(now, years):
    try:
        return now.replace(year=now.year + years)
    except ValueError:
        return now.replace(year=now.year + years, day=28)


def write_key(path, key):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def issued(subject, issuer, public_key, until, now):
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public_key)
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(until))


def initialize(root, address):
    ip = ip_address(address)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AuditLedger private CA")])
    ca = (issued(name, name, key.public_key(), expires_at(now, 25), now)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
          .sign(key, hashes.SHA256()))
    write_key(root / "ca.key", key)
    (root / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (root / "address").write_text(str(ip), encoding="ascii")
    rotate(root)


def rotate(root):
    global _active_context
    with _lock:
        now = datetime.now(timezone.utc)
        end = expires_at(now, 10)
        address = ip_address((root / "address").read_text(encoding="ascii"))
        ca_bytes = (root / "ca.pem").read_bytes()
        ca = x509.load_pem_x509_certificate(ca_bytes)
        if end > ca.not_valid_after_utc:
            raise ValueError("Срок действия центра сертификации составляет менее десяти лет.")
        issuer = serialization.load_pem_private_key((root / "ca.key").read_bytes(), None)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(address))])
        leaf = (issued(subject, ca.subject, key.public_key(), end, now)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .sign(issuer, hashes.SHA256()))
        revision = root / str(uuid4())
        revision.mkdir(mode=0o700)
        cert_file, key_file = revision / "cert.pem", revision / "key.pem"
        cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM) + ca_bytes)
        write_key(key_file, key)
        candidate = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        candidate.minimum_version = ssl.TLSVersion.TLSv1_2
        candidate.load_cert_chain(cert_file, key_file)
        pointer = root / (revision.name + ".next")
        pointer.write_text(revision.name, encoding="ascii")
        os.replace(pointer, root / "active")
        _active_context = candidate
        return leaf


def use_current_context(connection, _name, _initial_context):
    if _active_context is not None:
        connection.context = _active_context
