"""Работает с официальными каталогами и пакетами, подготовленными оператором сервера."""

import hashlib
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from . import catalog, cve_baseline, oval_fstec, oval_profiles, scanoval_archive, software_release, update_mirror
from .sources import cve, nvd
from .sources.base import CatalogError


KINDS = ("bdu", "bda", "cve", *nvd.FEEDS, "oval", "software")


def configured_path(name):
    value = os.getenv(name)
    if not value:
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else None


def root():
    path = configured_path("AUDIT_UPDATE_ROOT")
    if path is None:
        raise CatalogError("Задайте абсолютный каталог AUDIT_UPDATE_ROOT на сервере.")
    return path


def available(kind):
    inbox = configured_path("AUDIT_UPDATE_INBOX")
    directory = inbox / kind if inbox and kind in KINDS else None
    if directory is None or not directory.is_dir() or directory.is_symlink():
        return []
    extensions = (".tar.gz", ".zip") if kind == "oval" else (".zip",)
    return sorted(path.name for path in directory.iterdir()
                  if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", path.name)
                  and path.name.lower().endswith(extensions) and path.is_file() and not path.is_symlink())


def cve_cache():
    explicit = configured_path("AUDIT_CVE_CACHE_DIR")
    directory = configured_path("AUDIT_UPDATE_ROOT")
    return explicit or (directory / "cve-download" if directory else None)


def cve_transfer():
    directory = cve_cache()
    if directory is None:
        return None
    try:
        asset = cve.cached_asset(directory)
        archive = directory / "cve-baseline.zip"
        parts = directory / f".cve-{asset['sha256']}.chunks"
        size = (
            asset["size"] if archive.is_file() and archive.stat().st_size == asset["size"]
            else sum(part.stat().st_size for part in parts.iterdir() if part.name.isascii() and part.name.isdecimal())
            if parts.is_dir() else 0
        )
        return {"date": asset["date"], "total": asset["size"], "received": min(size, asset["size"])}
    except (ValueError, OSError):
        return None


def state():
    directory = configured_path("AUDIT_UPDATE_ROOT")
    versions, ovals, active = [], [], None
    if directory:
        archives = directory / "software" / "archives"
        versions = sorted((p.stem for p in archives.glob("*.zip") if p.is_file()),
                          key=lambda name: tuple(map(int, name.split("."))) if re.fullmatch(r"\d+\.\d+\.\d+", name)
                          else (0,), reverse=True)
        try:
            active = software_release.selected(directory / "software")
        except (CatalogError, OSError):
            active = "Ошибка выбора выпуска"
        for meta in (directory / "oval").glob("*/import.json"):
            try:
                info = json.loads(meta.read_text(encoding="utf-8"))
                ovals.append({"id": meta.parent.name, "timestamp": info["rules_timestamp"],
                              "count": sum(info["definition_classes"].values())})
            except (ValueError, OSError, KeyError, TypeError):
                continue
        ovals.sort(key=lambda info: info["timestamp"] or "", reverse=True)
    return {"files": {kind: available(kind) for kind in KINDS},
            "inbox": configured_path("AUDIT_UPDATE_INBOX") is not None,
            "oval_ready": directory is not None and bool(os.getenv("AUDIT_OVAL_ASTRA18_SPKI")
                                                        or configured_path("AUDIT_OVAL_TRUST_DIR")),
            "oval_profiles": oval_profiles.installed(directory) if directory else [],
            "fstec_oval_ready": directory is not None,
            "fstec_oval": oval_fstec.active(directory) if directory else None,
            "mirror": update_mirror.status(),
            "cve_transfer": cve_transfer(),
            "software_ready": directory is not None and bool(configured_path("AUDIT_SOFTWARE_TRUST_DIR")),
            "running": software_release.running_version(), "selected": active, "versions": versions, "ovals": ovals}


def apply_operation(kind, payload):
    package = payload.get("package")
    path = None
    if package:
        if package not in available(kind):
            raise CatalogError("Пакет отсутствует в каталоге обновлений.")
        path = configured_path("AUDIT_UPDATE_INBOX") / kind / package
    try:
        if kind == "oval" and payload.get("fstec"):
            if payload.get("mirror") or payload.get("profile"):
                raise CatalogError("Выберите один источник обновления OVAL.")
            if path is None:
                return oval_fstec.fetch(root())
            return oval_fstec.import_archive(path, root(), expected_sha256=os.getenv("AUDIT_OVAL_FSTEC_SHA256"))
        mirrored = bool(payload.get("mirror"))
        if mirrored:
            directory, trust = update_mirror.connection()
            path, manifest = update_mirror.consume(directory, kind, payload.get("profile"), trust_dir=trust)
            if kind == "cve":
                return cve_baseline.update(path.parent, mirrored=(path, manifest))
        if kind in {"bdu", "bda", "cve", *nvd.FEEDS}:
            if path is not None:
                return catalog.update(kind, path)
            if kind == "cve" and cve_cache():
                return cve_baseline.update(cve_cache())
            with TemporaryDirectory(prefix="audit-catalog-") as temporary:
                directory = Path(temporary)
                if kind == "cve":
                    return cve_baseline.update(directory)
                if kind in nvd.FEEDS:
                    return catalog.update(kind, directory / (kind + ".zip"), online=True, pages=3,
                                          page_size=100, recent=True)
                return catalog.update(kind, directory / (kind + ".zip"), online=True)
        if kind == "software" and path is not None:
            return software_release.prepare(path, root() / "software")
        if kind == "oval" and path is not None:
            if mirrored or path.suffix.lower() == ".zip":
                return oval_profiles.install(path, root())
            fingerprint = os.getenv("AUDIT_OVAL_ASTRA18_SPKI", "")
            oval_directory = root() / "oval"
            oval_directory.mkdir(parents=True, exist_ok=True)
            with TemporaryDirectory(prefix=".import-", dir=oval_directory) as temporary:
                with path.open("rb") as stream:
                    data = stream.read(12 * 1024**2 + 1)
                if len(data) > 12 * 1024**2:
                    raise CatalogError("Входной архив ScanOVAL превышает 12 МиБ.")
                edition = hashlib.sha256(data).hexdigest()
                target = oval_directory / edition
                if not (target / "import.json").is_file():
                    local_copy = Path(temporary) / "source.tar.gz"
                    local_copy.write_bytes(data)
                    scanoval_archive.import_astra18(local_copy, target, fingerprint)
                info = json.loads((target / "import.json").read_text(encoding="utf-8"))
                if info.get("archive_sha256") != edition or info["verification"]["spki_sha256"] != fingerprint.lower():
                    raise CatalogError("Редакция OVAL не соответствует текущей настройке доверия.")
                return {"edition": edition, "records": sum(info["definition_classes"].values())}
        raise CatalogError("Для этой операции требуется пакет из каталога обновлений.")
    except OSError as exc:
        raise CatalogError("Не удалось прочитать или сохранить пакет на сервере.") from exc
