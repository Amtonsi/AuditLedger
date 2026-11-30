"""Publish and consume a signed local mirror through a read-only file share."""

import os
import re
import shutil
from hashlib import file_digest
from pathlib import Path
from tempfile import TemporaryDirectory

from . import catalog
from .model import canonical
from .sources import cve, signatures
from .sources.base import CatalogError, json_document


SOURCES = ("bdu", "bda", "cve", "oval", "software")
MAX_BYTES = {key: cve.MAX_BASELINE if key == "cve" else 128 * 1024**2 for key in SOURCES}


def configured():
    value = os.getenv("AUDIT_MIRROR_ROOT")
    path = Path(value).expanduser() if value else None
    return path if path and path.is_absolute() else None


def index(directory, kind, profile=None):
    if kind not in SOURCES or profile and (kind != "oval" or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", profile)):
        raise CatalogError("Недопустимый источник или профиль зеркала.")
    base = directory / kind
    return (base / profile if profile else base) / "latest.json"


def available():
    directory = configured()
    return [kind for kind in SOURCES if directory and index(directory, kind).is_file()]


def oval_indexes():
    directory = configured()
    return sorted(path.parent.name for path in (directory / "oval").glob("*/latest.json")
                  if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", path.parent.name)) if directory else []


def check_file(path, manifest):
    if path.stat().st_size != manifest["size"]:
        raise CatalogError("Размер пакета зеркала не совпадает с манифестом.")
    with path.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != manifest["sha256"]:
            raise CatalogError("SHA-256 пакета зеркала не совпадает с манифестом.")


def consume(directory, kind, profile=None):
    locator = index(directory, kind, profile)
    with locator.open("rb") as stream:
        raw = stream.read(32 * 1024 + 1)
    if len(raw) > 32 * 1024:
        raise CatalogError("Манифест зеркала слишком большой.")
    envelope = json_document(raw)
    if not isinstance(envelope, dict) or set(envelope) != {"manifest", "signature"}:
        raise CatalogError("Некорректный манифест зеркала.")
    manifest = envelope["manifest"]
    signatures.verify(canonical(manifest), canonical(envelope["signature"]),
                      trust_env="AUDIT_MIRROR_TRUST_DIR", required=True)
    if (not isinstance(manifest, dict) or manifest.get("kind") != kind or manifest.get("format") != 1
            or manifest.get("profile") != profile
            or type(manifest.get("size")) is not int or not 0 < manifest["size"] <= MAX_BYTES[kind]
            or not isinstance(manifest.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", manifest["sha256"])):
        raise CatalogError("Метаданные пакета зеркала недействительны.")
    path = locator.with_name(manifest["sha256"] + ".bin")
    check_file(path, manifest)
    return path, manifest


def publish(directory, kind, source, extra=None):
    extra = extra or {}
    destination = index(directory, kind, extra.get("profile"))
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not 0 < source.stat().st_size <= MAX_BYTES[kind]:
        raise CatalogError("Пакет зеркала выходит за пределы размера.")
    with TemporaryDirectory(prefix=".mirror-", dir=destination.parent) as temp:
        stage = Path(temp) / "content"
        shutil.copyfile(source, stage)
        with stage.open("rb") as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        manifest = {"format": 1, "kind": kind, "size": stage.stat().st_size, "sha256": digest, **extra}
        check_file(stage, manifest)
        signature = signatures.signed_manifest(canonical(manifest), key_env="AUDIT_MIRROR_SIGNING_KEY")
        if signature is None:
            raise CatalogError("Для публикации требуется AUDIT_MIRROR_SIGNING_KEY.")
        content = destination.with_name(manifest["sha256"] + ".bin")
        if content.is_file():
            check_file(content, manifest)
        else:
            stage.replace(content)
        manifest_file = Path(temp) / "latest.json"
        manifest_file.write_bytes(canonical({"manifest": manifest, "signature": json_document(signature)}))
        manifest_file.replace(destination)
    return manifest


def refresh(directory, kind):
    if not os.getenv("AUDIT_MIRROR_SIGNING_KEY"):
        raise CatalogError("Для публикации требуется AUDIT_MIRROR_SIGNING_KEY.")
    staging = directory / ".downloads" / kind
    asset = catalog.download_base(kind, staging)
    extra = {key: asset[key] for key in ("date", "asset", "url", "sha256", "size")} if kind == "cve" else {}
    return publish(directory, kind, Path(asset["path"]), extra)
