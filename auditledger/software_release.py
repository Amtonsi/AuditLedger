"""Подготавливает аутентифицированные автономные выпуски для сервера, управляемого его оператором."""

import hashlib
import os
import re
import sys
import tempfile
import tomllib
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

from .db import ROOT
from .model import canonical
from .sources import signatures
from .sources.archives import safe_path, zip_entries
from .sources.base import CatalogError, json_document


MANIFEST = "release.json"
MAX_RELEASE = 120 * 1024**2
REQUIRED = {"pyproject.toml", "auditledger/__main__.py", "auditledger/app.py"}
TOP_LEVEL = {"LICENSE", "pyproject.toml", "uv.lock"}
DIRECTORIES = {"auditledger", "checks", "contracts", "migrations"}
EXTENSIONS = {".py", ".html", ".css", ".js", ".svg", ".png", ".ttf", ".woff2", ".wasm", ".json", ".txt", ".sql", ".xml"}
DOS_NAME = re.compile(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", re.I)


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", value):
        raise CatalogError("Версия выпуска должна иметь формат X.Y.Z.")
    return value


def running_version():
    with (ROOT / "pyproject.toml").open("rb") as stream:
        return tomllib.load(stream)["project"]["version"]


def allowed(name):
    parts = name.split("/")
    return safe_path(name) and all(
        not part.endswith(".") and not DOS_NAME.fullmatch(part.split(".")[0]) for part in parts
    ) and (name in TOP_LEVEL or len(parts) > 1 and parts[0] in DIRECTORIES and
           PurePosixPath(name).suffix in EXTENSIONS)


def build(output, *, root=ROOT):
    with (root / "pyproject.toml").open("rb") as stream:
        release = version(tomllib.load(stream)["project"]["version"])
    paths = list(root / name for name in TOP_LEVEL if (root / name).is_file())
    for directory in DIRECTORIES:
        paths.extend(path for path in (root / directory).rglob("*") if path.is_file()
                     and allowed(path.relative_to(root).as_posix()))
    members = {}
    total = 0
    for path in sorted(paths):
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise CatalogError("Обнаружена ссылка в дереве выпуска.")
        data = path.read_bytes() if path.stat().st_size <= MAX_RELEASE - total else None
        if data is None or total + len(data) > MAX_RELEASE:
            raise CatalogError("Выпуск превысил допустимый размер.")
        members[name] = data
        total += len(data)
    if not REQUIRED <= members.keys():
        raise CatalogError("Не найдены обязательные файлы сервера.")
    manifest = canonical({"format": 1, "product": "AuditLedger", "version": release,
                          "files": {name: hashlib.sha256(content).hexdigest() for name, content in members.items()}})
    signature = signatures.signed_manifest(manifest, key_env="AUDIT_SOFTWARE_SIGNING_KEY")
    if signature is None:
        raise CatalogError("Для сборки требуется ключ AUDIT_SOFTWARE_SIGNING_KEY.")
    with tempfile.TemporaryDirectory(prefix=".release-", dir=output.absolute().parent) as temporary:
        path = Path(temporary) / "release.zip"
        with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
            for name, content in {**members, MANIFEST: manifest, signatures.NAME: signature}.items():
                archive.writestr(name, content)
        os.replace(path, output)
    return release


def inspect(path, *, extract=None):
    if path.stat().st_size > MAX_RELEASE:
        raise CatalogError("Архив выпуска превысил допустимый размер.")
    try:
        with ZipFile(path) as archive:
            files = zip_entries(archive, max_bytes=MAX_RELEASE, max_entries=4000)
            if not {MANIFEST, signatures.NAME} <= files.keys():
                raise CatalogError("В выпуске отсутствует манифест или подпись.")
            if files[MANIFEST].file_size > 1024**2 or files[signatures.NAME].file_size > 8192:
                raise CatalogError("Некорректный размер манифеста или подписи.")
            payload = archive.read(MANIFEST)
            signer = signatures.verify(payload, archive.read(signatures.NAME),
                                       trust_env="AUDIT_SOFTWARE_TRUST_DIR", required=True)
            manifest = json_document(payload)
            if (not isinstance(manifest, dict) or set(manifest) != {"format", "product", "version", "files"}
                    or manifest["format"] != 1 or manifest["product"] != "AuditLedger"):
                raise CatalogError("Некорректный манифест выпуска AuditLedger.")
            release = version(manifest["version"])
            declared = manifest["files"]
            if (not isinstance(declared, dict) or not REQUIRED <= declared.keys()
                    or declared.keys() != files.keys() - {MANIFEST, signatures.NAME}):
                raise CatalogError("Состав архива выпуска отличается от манифеста.")
            for name, digest in declared.items():
                if not allowed(name) or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                    raise CatalogError("Недопустимая запись в манифесте выпуска.")
                data = archive.read(files[name])
                if hashlib.sha256(data).hexdigest() != digest:
                    raise CatalogError("Хеш содержимого выпуска не совпадает с манифестом.")
                if name == "pyproject.toml":
                    if tomllib.loads(data.decode("utf-8")).get("project", {}).get("version") != release:
                        raise CatalogError("Версии приложения и манифеста выпуска не совпадают.")
                if extract:
                    target = extract.joinpath(*name.split("/"))
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            return {"version": release, "signer": signer, "manifest": hashlib.sha256(payload).hexdigest()}
    except (BadZipFile, ValueError, EOFError, RuntimeError, NotImplementedError) as exc:
        if isinstance(exc, CatalogError):
            raise
        raise CatalogError("Не удалось прочитать выпуск AuditLedger.") from exc


def prepare(path, directory):
    archives = directory / "archives"
    archives.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".verified-", dir=archives) as temporary:
        staged = Path(temporary) / "release.zip"
        if path.stat().st_size > MAX_RELEASE:
            raise CatalogError("Архив выпуска превысил допустимый размер.")
        with path.open("rb") as original, staged.open("wb") as copy:
            while chunk := original.read(1024**2):
                copy.write(chunk)
                if copy.tell() > MAX_RELEASE:
                    raise CatalogError("Архив выпуска превысил допустимый размер.")
        info = inspect(staged)
        target = archives / (info["version"] + ".zip")
        try:
            os.link(staged, target)
        except FileExistsError:
            if inspect(target)["manifest"] != info["manifest"]:
                raise CatalogError("Эта версия уже подготовлена с другим содержимым.")
    return info


def selected(directory):
    pointer = directory / "active"
    return version(pointer.read_text(encoding="ascii").strip()) if pointer.is_file() else None


def activate(directory, release):
    release = version(release)
    archive = directory / "archives" / (release + ".zip")
    if not archive.is_file():
        raise CatalogError("Сначала подготовьте подписанный выпуск.")
    with tempfile.TemporaryDirectory(prefix=".activate-", dir=directory) as temporary:
        base = Path(temporary)
        info = inspect(archive)
        if info["version"] != release:
            raise CatalogError("Версия подготовленного выпуска изменилась.")
        pointer = base / "active"
        pointer.write_text(release + "\n", encoding="ascii")
        os.replace(pointer, directory / "active")
    return info


def run(directory, command):
    release = selected(directory)
    if not release:
        raise CatalogError("Сначала выберите выпуск через software-activate.")
    # Повторно проверять в отдельном закрытом каталоге, чтобы исполняемое дерево точно соответствовало подписанному.
    with tempfile.TemporaryDirectory(prefix=".run-", dir=directory) as temporary:
        source = Path(temporary) / "source"
        info = inspect(directory / "archives" / (release + ".zip"), extract=source)
        if info["version"] != release:
            raise CatalogError("Версия выбранного выпуска изменилась.")
        import subprocess
        # Разрешать пакет только в проверенном дереве. Встроенный Python иначе
        # может импортировать установленную копию даже при запуске из этого дерева.
        launch = (
            "from importlib.machinery import PathFinder\n"
            "from importlib.util import module_from_spec\n"
            "import os, runpy, sys\n"
            "spec = PathFinder.find_spec('auditledger', [os.getcwd()])\n"
            "package = module_from_spec(spec)\n"
            "sys.modules[spec.name] = package\n"
            "spec.loader.exec_module(package)\n"
            "runpy.run_module('auditledger', run_name='__main__', alter_sys=True)"
        )
        return subprocess.call([sys.executable, "-E", "-B", "-c", launch, command], cwd=source)
