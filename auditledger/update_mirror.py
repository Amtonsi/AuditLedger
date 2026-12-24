"""Публикует и использует подписанное локальное зеркало через общий файловый ресурс только для чтения."""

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


def absolute_path(name):
    value = os.getenv(name)
    path = Path(value).expanduser() if value else None
    return path if path and path.is_absolute() else None


def locations():
    if "AUDIT_MIRROR_ROOT" in os.environ or "AUDIT_MIRROR_TRUST_DIR" in os.environ:
        return absolute_path("AUDIT_MIRROR_ROOT"), absolute_path("AUDIT_MIRROR_TRUST_DIR"), False
    state = absolute_path("AUDIT_UPDATE_ROOT")
    return (state / "mirror", state / "mirror-trust", True) if state else (None, None, False)


def usable_directory(path, managed):
    return path is not None and path.is_dir() and not (managed and (path.is_symlink() or path.is_junction()))


def prepare_folders():
    directory, trust, managed = locations()
    if not managed:
        raise CatalogError("Для этого сервера папки зеркала настраиваются системным администратором.")
    try:
        for path in (directory, trust):
            path.mkdir(parents=True, exist_ok=True)
            if not usable_directory(path, managed=True):
                raise CatalogError("Папки локального зеркала должны быть обычными каталогами.")
    except OSError as exc:
        raise CatalogError("Не удалось создать папки зеркала. Проверьте права службы AuditLedger.") from exc


def index(directory, kind, profile=None):
    if kind not in SOURCES or profile and (kind != "oval" or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", profile)):
        raise CatalogError("Недопустимый источник или профиль зеркала.")
    base = directory / kind
    return (base / profile if profile else base) / "latest.json"


def check_file(path, manifest):
    if path.stat().st_size != manifest["size"]:
        raise CatalogError("Размер пакета зеркала не совпадает с манифестом.")
    with path.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != manifest["sha256"]:
            raise CatalogError("SHA-256 пакета зеркала не совпадает с манифестом.")


def read_manifest(directory, kind, profile=None, *, trust_dir=None):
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
                      trust_env="AUDIT_MIRROR_TRUST_DIR", trust_dir=trust_dir, required=True)
    if (not isinstance(manifest, dict) or manifest.get("kind") != kind or manifest.get("format") != 1
            or manifest.get("profile") != profile
            or type(manifest.get("size")) is not int or not 0 < manifest["size"] <= MAX_BYTES[kind]
            or not isinstance(manifest.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", manifest["sha256"])):
        raise CatalogError("Метаданные пакета зеркала недействительны.")
    path = locator.with_name(manifest["sha256"] + ".bin")
    return path, manifest


def package(directory, kind, profile=None, *, trust_dir=None):
    path, manifest = read_manifest(directory, kind, profile, trust_dir=trust_dir)
    if not path.is_file() or path.stat().st_size != manifest["size"]:
        raise CatalogError("Пакет отсутствует или его размер не совпадает с манифестом.")
    return path, manifest


def consume(directory, kind, profile=None, *, trust_dir=None):
    path, manifest = read_manifest(directory, kind, profile, trust_dir=trust_dir)
    check_file(path, manifest)
    return path, manifest


def connection():
    directory, trust, managed = locations()
    if not usable_directory(directory, managed) or not usable_directory(trust, managed):
        raise CatalogError("Папка зеркала или папка открытых ключей недоступна.")
    return directory, trust


def status():
    directory, trust, managed = locations()
    state = {"directory": directory, "trust": trust, "managed": managed, "packages": []}
    if not usable_directory(directory, managed) or not usable_directory(trust, managed):
        return {**state, "status": "unavailable" if directory or trust else "unconfigured"}
    try:
        keys = [path for path in trust.glob("*.pem") if re.fullmatch(r"[a-f0-9]{64}\.pem", path.name) and path.is_file()]
        if not keys:
            return {**state, "status": "no_keys"}
        candidates = [(kind, None) for kind in SOURCES if index(directory, kind).is_file()]
        candidates.extend(("oval", path.parent.name) for path in sorted((directory / "oval").glob("*/latest.json"))
                          if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", path.parent.name) and path.is_file())
        for kind, profile in candidates:
            try:
                package(directory, kind, profile, trust_dir=trust)
                error = None
            except (ValueError, OSError):
                error = "Проверьте подпись, открытый ключ и наличие пакета."
            state["packages"].append({"kind": kind, "profile": profile, "error": error})
    except OSError:
        return {**state, "status": "unavailable"}
    return {**state, "status": "packages" if state["packages"] else "empty"}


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
        try:
            check_file(content, manifest)
        except (FileNotFoundError, CatalogError):
            # Проверенная копия может восстановить отсутствующий или повреждённый файл с контентной адресацией.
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
