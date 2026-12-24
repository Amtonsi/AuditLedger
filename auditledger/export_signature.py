"""Отсоединённые подписи Ed25519 для подготовленных экспортов аудита."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import StringConstraints

from .model import StrictModel, canonical, sha256
from .sources.base import CatalogError, json_document


MAX_SIGNATURE = 4096
SourceID = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,47}$")]
HexDigest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class CollectorKey(StrictModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80,
                                          pattern=r"^[^\x00-\x1f\x7f]+$")]
    public_key: HexDigest


class ExportMetadata(StrictModel):
    version: Literal["auditledger-export-v1"]
    project: UUID
    source: SourceID
    asset: Annotated[str, StringConstraints(min_length=1, max_length=160)]
    platform: Literal["windows", "linux"]
    format: Literal["oval-results", "oval-syschar", "inventory", "windows-snapshot"]
    digest: HexDigest
    signed_at: datetime


class SignedExport(StrictModel):
    metadata: ExportMetadata
    signature: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{128}$")]
    public_key: HexDigest


def signature_path(report_path):
    return Path(str(report_path) + ".sig.json")


def load_private_key(path):
    with path.open("rb") as stream:
        data = stream.read(8193)
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CatalogError("Укажите закрытый ключ Ed25519 в формате PEM.") from exc
    if len(data) > 8192 or not isinstance(key, Ed25519PrivateKey):
        raise CatalogError("Укажите закрытый ключ Ed25519 в формате PEM.")
    return key


def create_key(path, name):
    key = Ed25519PrivateKey.generate()
    settings = CollectorKey(name=name, public_key=key.public_key().public_bytes_raw().hex())
    key_data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as stream:
        stream.write(key_data)
    return settings


def metadata_for(data, *, project, source, asset, platform, kind, signed_at):
    return ExportMetadata(version="auditledger-export-v1", project=project, source=source, asset=asset,
                          platform=platform, format=kind, digest=sha256(data), signed_at=signed_at)


def sign(data, key, **binding):
    metadata = metadata_for(data, signed_at=datetime.now(timezone.utc), **binding)
    signature = key.sign(canonical(metadata.model_dump(mode="json")))
    return SignedExport(metadata=metadata, signature=signature.hex(), public_key=key.public_key().public_bytes_raw().hex())


def verify(data, envelope, source):
    try:
        decoded = envelope.decode("utf-8")
        json_document(decoded)
        signed = SignedExport.model_validate_json(decoded)
    except ValueError as exc:
        raise CatalogError("Файл подписи выгрузки имеет неверный формат.") from exc
    key = next((key for key in source.collector_keys if key.public_key == signed.public_key), None)
    if key is None:
        raise CatalogError("Ключ сборщика отсутствует в настройках доверия источника.")
    signed_at = signed.metadata.signed_at
    if signed_at.tzinfo is None or signed_at > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise CatalogError("Время подписи требует часового пояса и не может опережать часы сервера более чем на 5 минут.")
    expected = metadata_for(data, project=source.project_id, source=source.collection_id or source.id,
                            asset=source.asset, platform=source.platform, kind=source.format, signed_at=signed_at)
    if signed.metadata != expected:
        raise CatalogError("Подпись относится к другому файлу, узлу, формату или источнику проекта.")
    public = bytes.fromhex(key.public_key)
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(signed.signature),
                                                         canonical(signed.metadata.model_dump(mode="json")))
    except InvalidSignature as exc:
        raise CatalogError("Подпись выгрузки не прошла проверку.") from exc
    return {"name": key.name, "fingerprint": sha256(public), "signed_at": signed_at.isoformat(),
            "format": source.format, "sha256": signed.metadata.digest}
