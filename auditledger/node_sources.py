"""Читает фиксированные экспорты аудита через аутентифицированный сеанс операционной системы."""

import gzip
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import zlib
from io import BytesIO
from ipaddress import ip_address, ip_network
from pathlib import Path
from threading import BoundedSemaphore
from typing import Annotated, Literal
from uuid import UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import Field, StringConstraints

from .applicability import Text, normalize_asset
from . import export_signature
from .export_signature import CollectorKey
from .model import StrictModel
from .sources.base import CatalogError, json_document


SOURCE_ID_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,47}$"
MAX_CONFIG = 64 * 1024
MAX_COLLECTION_ENTRIES = 4096
READ_TIMEOUT = 8
READ_SLOTS = BoundedSemaphore(4)
Platform = Literal["windows", "linux"]
LocalPath = Annotated[str, StringConstraints(min_length=1, max_length=1024, pattern=r"^[^\x00-\x1f]+$")]
ExportFormat = Literal["oval-results", "oval-syschar", "inventory", "windows-snapshot"]
EXPORT_NAME = re.compile(
    r"(v4|v6)-([0-9a-f.]+)\.(windows|linux)\."
    r"(oval-results\.xml|oval-syschar\.xml|inventory\.json|windows-snapshot\.json(?:\.gz)?)"
)


class SignedDefinitions(StrictModel):
    path: LocalPath
    signature: LocalPath
    public_key: LocalPath
    spki_sha256: Annotated[str, StringConstraints(pattern=r"^[a-fA-F0-9]{64}$")]

    def paths(self):
        return self.path, self.signature, self.public_key


class ProfileDefinitions(StrictModel):
    profile: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")]
    sha256: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


Definitions = LocalPath | SignedDefinitions | ProfileDefinitions


class Source(StrictModel):
    id: Annotated[str, StringConstraints(pattern=SOURCE_ID_PATTERN)]
    project_id: UUID
    name: Text
    asset: Text
    format: ExportFormat
    path: LocalPath
    platform: Platform
    expected_hostname: Text | None = None
    definitions: Definitions | None = None
    collector_keys: list[CollectorKey] = Field(default_factory=list, max_length=8)
    collection_id: Annotated[str, StringConstraints(pattern=SOURCE_ID_PATTERN)] | None = Field(default=None, exclude=True)

    @property
    def filename(self):
        return Path(self.path).name


class Collection(StrictModel):
    id: Annotated[str, StringConstraints(pattern=SOURCE_ID_PATTERN)]
    project_id: UUID
    name: Text
    path: LocalPath
    definitions: dict[Platform, Definitions] = Field(default_factory=dict, max_length=2)
    collector_keys: list[CollectorKey] = Field(default_factory=list, max_length=8)


class Manifest(StrictModel):
    sources: list[Source] = Field(default_factory=list, max_length=256)
    collections: list[Collection] = Field(default_factory=list, max_length=16)


class SourceError(ValueError):
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


def read_manifest(*, db=None):
    manifest = read_configured_manifest()
    collections = [group for group in manifest.collections if group.collector_keys]
    if not collections or (db is None and not os.getenv("AUDIT_DATABASE_URL")):
        return manifest
    if db is None:
        from .db import connect

        with connect() as connection:
            return apply_folder_paths(manifest, connection)
    return apply_folder_paths(manifest, db)


def apply_folder_paths(manifest, db):
    rows = db.execute("SELECT project_id, collection_id, path FROM snapshot_folder_paths").fetchall()
    paths = {(row["project_id"], row["collection_id"]): row["path"] for row in rows}
    for group in manifest.collections:
        if group.collector_keys:
            group.path = paths.get((group.project_id, group.id), group.path)
    return manifest


def local_folder_path(value):
    path = Path(value)
    if (not path.is_absolute() or path.drive.startswith("\\") or
            ".." in path.parts or any(ord(character) < 32 for character in value)):
        raise SourceError("Укажите абсолютный путь к локальной папке на сервере.", 422)
    run_reader("check-folder", str(path), MAX_COLLECTION_ENTRIES)
    return str(path)


def read_configured_manifest():
    configured = os.getenv("AUDIT_NODE_SOURCES_FILE")
    if not configured:
        return Manifest()
    try:
        path = Path(configured)
        if not path.is_absolute():
            raise ValueError("Expected absolute manifest path")
        with path.open("rb") as handle:
            raw = handle.read(MAX_CONFIG + 1)
        if not 0 < len(raw) <= MAX_CONFIG:
            raise ValueError("Manifest outside size limits")
        text = raw.decode("utf-8-sig")
        json_document(text)
        manifest = Manifest.model_validate_json(text)
        entries = [*manifest.sources, *manifest.collections]
        if len({(item.project_id, item.id) for item in entries}) != len(entries):
            raise ValueError("Duplicate project source")
        paths = [entry.path for entry in entries]
        definitions = [source.definitions for source in manifest.sources if source.definitions]
        definitions.extend(item for group in manifest.collections for item in group.definitions.values())
        for definition in definitions:
            if not isinstance(definition, ProfileDefinitions):
                paths.extend(definition.paths() if isinstance(definition, SignedDefinitions) else (definition,))
        if any(not Path(path).is_absolute() for path in paths):
            raise ValueError("Expected absolute export path")
        for source in manifest.sources:
            source.asset = normalize_asset(source.asset)
        return manifest
    except (OSError, ValueError) as exc:
        raise SourceError("Настройки источников недоступны или неверны. Обратитесь к администратору сервера.", 503) from exc


def match_export(group, name):
    matched = EXPORT_NAME.fullmatch(name)
    if matched is None:
        return None
    version, token, platform, extension = matched.groups()
    kind = extension.removesuffix(".gz").rsplit(".", 1)[0]
    if kind == "windows-snapshot" and (platform != "windows" or not group.collector_keys):
        return None
    try:
        if version == "v4":
            address = ip_address(token)
            if address.version != 4 or str(address) != token:
                return None
        else:
            if len(token) != 32:
                return None
            address = ip_address(bytes.fromhex(token))
    except ValueError:
        return None
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        return None
    fingerprint = hashlib.sha256(f"{group.id}/{name}".encode("ascii")).hexdigest()[:30]
    return Source(id=f"fleet-{fingerprint}", project_id=group.project_id, name=group.name, asset=str(address),
                  path=str(Path(group.path) / name), format=kind,
                  platform=platform, definitions=group.definitions.get(platform),
                  collector_keys=group.collector_keys, collection_id=group.id)


def discover_for(project_id, *, manifest=None, folder_id=None, folders_only=False):
    manifest = manifest if manifest is not None else read_manifest()
    sources = {} if folders_only else {item.id: item for item in manifest.sources if item.project_id == project_id}
    warnings = []
    for group in manifest.collections:
        if group.project_id != project_id or (folder_id is not None and group.id != folder_id):
            continue
        try:
            names = json.loads(run_reader("list", group.path, MAX_COLLECTION_ENTRIES))
        except SourceError as exc:
            warnings.append(f"{group.name}: {exc}")
            continue
        for name in names:
            match = match_export(group, name)
            if match is not None:
                sources.setdefault(match.id, match)
    return list(sources.values()), warnings


def range_bounds(scope):
    try:
        scope = scope.replace("–", "-").replace("—", "-")
        if "%" in scope:
            raise ValueError("Scoped addresses not supported")
        if "-" in scope:
            first, last = (ip_address(part.strip()) for part in scope.split("-", 1))
        else:
            network = ip_network(scope.strip(), strict=True)
            first, last = network.network_address, network.broadcast_address
        if first.version != last.version or int(first) > int(last):
            raise ValueError("Invalid bounds")
    except ValueError as exc:
        raise SourceError("Укажите IP, подсеть CIDR или диапазон в виде «начало-конец».", 422) from exc
    return first, last


def in_range(value, bounds):
    if "%" in value:
        return False
    try:
        address = ip_address(value)
    except ValueError:
        return False
    first, last = bounds
    return address.version == first.version and first <= address <= last


def select_range(sources, scope):
    bounds = range_bounds(scope)
    return [source for source in sources if in_range(source.asset, bounds)]


def run_reader(operation, path, limit):
    if not READ_SLOTS.acquire(blocking=False):
        raise SourceError("Источники заняты. Повторите чтение позже.", 503)
    try:
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).with_name("_read_export.py")), operation, str(limit), path],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=READ_TIMEOUT, check=False, env={key: value for key, value in os.environ.items()
                                                   if key.upper() in {"SYSTEMROOT", "WINDIR"}},
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise SourceError("Источник не ответил за отведённое время.", 504) from exc
    except OSError as exc:
        raise SourceError("Не удалось открыть источник.", 503) from exc
    finally:
        READ_SLOTS.release()
    if result.returncode == 2:
        raise SourceError("Доступ к выгрузке запрещён для учётной записи службы.", 403)
    if result.returncode == 3:
        raise SourceError("Выгрузка отсутствует или недоступна.", 502)
    if result.returncode == 4:
        raise SourceError("Каталог превышает лимит в 4096 записей." if operation == "list" else
                          "Выгрузка пуста или превышает допустимый размер.", 422)
    if result.returncode != 0:
        raise SourceError("Не удалось прочитать выгрузку.", 502)
    return result.stdout


def read_export(source, limit):
    return run_reader("read", source.path, limit)


def unpack_snapshot(data, limit):
    if not data.startswith(b"\x1f\x8b"):
        raise CatalogError("Ожидается снимок в формате gzip.")
    try:
        with gzip.GzipFile(fileobj=BytesIO(data)) as stream:
            payload = stream.read(limit + 1)
    except (OSError, EOFError, zlib.error) as exc:
        raise CatalogError("Сжатый снимок повреждён.") from exc
    if not 0 < len(payload) <= limit:
        raise CatalogError("Распакованный снимок пуст или превышает допустимый размер.")
    return payload


def read_verified_export(source, limit):
    compressed = source.format == "windows-snapshot" and source.filename.lower().endswith(".json.gz")
    if compressed and not source.collector_keys:
        raise CatalogError("Для сжатого снимка нужна подпись сборщика.")
    data = read_export(source, limit)
    if not source.collector_keys:
        return data, None
    try:
        envelope = run_reader("read", str(export_signature.signature_path(source.path)),
                              export_signature.MAX_SIGNATURE)
    except SourceError as exc:
        raise SourceError(f"Подпись сборщика. {exc}", exc.status) from exc
    evidence = export_signature.verify(data, envelope, source)
    if not compressed:
        return data, evidence
    payload = unpack_snapshot(data, limit)
    return payload, {**evidence, "encoding": "gzip", "file_bytes": len(data), "payload_bytes": len(payload),
                     "payload_sha256": hashlib.sha256(payload).hexdigest()}


def read_definitions(config, limit, *, platform=None):
    if isinstance(config, ProfileDefinitions):
        from . import maintenance, oval_profiles

        try:
            return oval_profiles.resolve(maintenance.root(), config.profile, config.sha256, platform)
        except OSError as exc:
            raise SourceError("Закреплённая редакция OVAL недоступна.", 503) from exc
    if not isinstance(config, SignedDefinitions):
        return run_reader("read", config, limit), None
    data = run_reader("read", config.path, limit)
    signature = run_reader("read", config.signature, 8 * 1024)
    pem = run_reader("read", config.public_key, 16 * 1024)
    return data, verify_definitions(data, signature, pem, config.spki_sha256)


def verify_definitions(data, signature, pem, spki_sha256):
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CatalogError("Не удалось прочитать открытый ключ для определений OVAL.") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise CatalogError("Для этой подписи определений OVAL требуется открытый ключ RSA.")
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hashlib.sha256(der).hexdigest()
    if not hmac.compare_digest(fingerprint, spki_sha256.lower()):
        raise CatalogError("Открытый ключ определений OVAL не совпадает с закреплённым отпечатком.")
    try:
        key.verify(signature, data, padding.PKCS1v15(), hashes.SHA512())
    except InvalidSignature as exc:
        raise CatalogError("Подпись файла определений OVAL не прошла проверку.") from exc
    return {"algorithm": "RSA PKCS#1 v1.5 / SHA-512", "spki_sha256": fingerprint, "key_bits": key.key_size}


def validate_inventory(source, inventory):
    if inventory.asset != source.asset or inventory.method == "synthetic":
        raise CatalogError("Инвентаризация не соответствует настроенному узлу.")
    for check in inventory.checks:
        platform = check.product.platform
        if platform and platform.casefold() in {"windows", "linux"} and platform.casefold() != source.platform:
            raise CatalogError("Платформа в инвентаризации не соответствует источнику.")
    inventory.method = "authenticated_export"
