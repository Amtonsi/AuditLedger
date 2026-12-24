"""Импортирует многокомпонентный поток Windows OVAL, публикуемый БДУ ФСТЭК."""

import hashlib
import json
import os
import re
import shutil
import ssl
from collections import Counter
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZipFile

import httpx
import truststore
from defusedxml.ElementTree import iterparse
from defusedxml.common import DefusedXmlException
from xml.etree.ElementTree import ParseError

from . import catalog, oval
from .model import canonical, sha256
from .sources.archives import zip_entries
from .sources.base import CatalogError


URL = "https://bdu.fstec.ru/files/scanoval.zip"
MAX_ARCHIVE = 64 * 1024**2
MAX_PARTS = 8
PART = re.compile(r"AllForFSTEC_(\d{4})_(\d{2})_(\d{2})_create_sign_part([1-9]\d*)\.xml", re.ASCII | re.IGNORECASE)
PROFILE = re.compile(r"fstec-windows-part[1-9]\d*", re.ASCII)
HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)
DEF = f"{{{oval.NS['d']}}}"
COMMON = f"{{{oval.NS['c']}}}"
SIGNATURE = "{http://www.w3.org/2000/09/xmldsig#}Signature"


def describe(path):
    stack = []
    counts = Counter()
    tests = Counter()
    ids = set()
    stamp, schema, signed = None, None, False
    for event, node in iterparse(path, events=("start", "end"), forbid_dtd=True):
        if event == "start":
            if not stack and node.tag != DEF + "oval_definitions":
                raise CatalogError("Ожидается документ определений OVAL.")
            stack.append(node)
            continue
        if len(stack) == 3:
            parent = stack[-2].tag
            if parent == DEF + "generator":
                if node.tag == COMMON + "timestamp":
                    stamp = node.text
                if node.tag == COMMON + "schema_version":
                    schema = node.text
            if parent == DEF + "definitions" and node.tag == DEF + "definition":
                identifier = node.get("id", "")
                if not oval.DEFINITION_ID.fullmatch(identifier) or identifier in ids or len(ids) >= oval.MAX_DEFINITIONS:
                    raise CatalogError("Некорректный или повторный идентификатор определения OVAL.")
                ids.add(identifier)
                counts[node.get("class", "unknown")] += 1
            if parent == DEF + "tests":
                tests[node.tag.rsplit("}", 1)[-1]] += 1
        if len(stack) == 2 and node.tag == SIGNATURE:
            signed = True
        stack.pop()
        if stack:
            stack[-1].remove(node)
    if not counts["vulnerability"] or not stamp or not schema or not signed:
        raise CatalogError("В части ФСТЭК отсутствуют правила, метаданные OVAL или XML-подпись.")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"sha256": digest, "records": len(ids), "classes": dict(counts), "tests": dict(tests),
            "rules_timestamp": stamp, "schema_version": schema, "xml_signature_present": signed}


def import_archive(source, root, *, expected_sha256=None, official_download=False):
    if not official_download and (not isinstance(expected_sha256, str) or not HASH.fullmatch(expected_sha256)):
        raise CatalogError("Для локального ZIP ФСТЭК требуется закреплённый SHA-256.")
    base = root / "oval-fstec"
    base.mkdir(parents=True, exist_ok=True)
    try:
        with TemporaryDirectory(prefix=".import-", dir=base) as temporary:
            temporary = Path(temporary)
            with source.open("rb") as stream:
                raw = stream.read(MAX_ARCHIVE + 1)
            if not 0 < len(raw) <= MAX_ARCHIVE:
                raise CatalogError("Архив ФСТЭК отсутствует или превышает 64 МиБ.")
            digest = sha256(raw)
            if expected_sha256 and expected_sha256 != digest:
                raise CatalogError("SHA-256 архива ФСТЭК не совпадает с закреплённым значением.")
            archive_path = temporary / "source.zip"
            archive_path.write_bytes(raw)
            stage = temporary / "edition"
            stage.mkdir()
            parts = []
            with ZipFile(archive_path) as archive:
                entries = zip_entries(archive, max_bytes=oval.MAX_DEFINITIONS_FILE * MAX_PARTS, max_entries=MAX_PARTS)
                for name, item in entries.items():
                    match = PART.fullmatch(name)
                    if match is None or not 0 < item.file_size <= oval.MAX_DEFINITIONS_FILE:
                        raise CatalogError("Неподдерживаемый файл в ZIP ФСТЭК.")
                    year, month, day, part = map(int, match.groups())
                    issued = date(year, month, day).isoformat()
                    profile = f"fstec-windows-part{part}"
                    path = stage / (profile + ".xml")
                    with archive.open(item) as source_stream, path.open("xb") as target:
                        shutil.copyfileobj(source_stream, target)
                    info = describe(path)
                    if not info["rules_timestamp"].startswith(issued + "T"):
                        raise CatalogError("Даты файла и генератора OVAL расходятся.")
                    parts.append({**info, "part": part, "profile": profile, "platform": "windows", "filename": name,
                                  "origin": URL, "published_date": issued})
            parts.sort(key=lambda info: info["part"])
            if (len(parts) < 2 or [p["part"] for p in parts] != list(range(1, len(parts) + 1))
                    or len({p["published_date"] for p in parts}) != 1):
                raise CatalogError("ZIP ФСТЭК должен содержать все последовательные части одной редакции.")
            info = {"format": 1, "sha256": digest, "origin": URL, "parts": parts,
                    "published_date": parts[0]["published_date"], "records": sum(p["records"] for p in parts),
                    "verification": "official-https" if official_download else "pinned-sha256",
                    "xml_signatures_verified": False}
            (stage / "manifest.json").write_bytes(canonical(info))
            try:
                stage.rename(base / digest)
            except OSError:
                existing = read_edition(base / digest)
                if existing is None or existing["parts"] != parts:
                    raise
                info = existing
            active = temporary / "active.json"
            active.write_bytes(canonical({"sha256": digest}))
            active.replace(base / "active.json")
            return info
    except CatalogError:
        raise
    except (BadZipFile, DefusedXmlException, ParseError, ValueError, RuntimeError, OSError) as exc:
        raise CatalogError("Не удалось проверить ZIP или XML редакции OVAL ФСТЭК.") from exc


def read_edition(directory):
    try:
        with (directory / "manifest.json").open("rb") as stream:
            info = json.loads(stream.read(64 * 1024))
        return info if info["sha256"] == directory.name and info["origin"] == URL else None
    except (OSError, TypeError, ValueError, KeyError):
        return None


def active(root):
    base = root / "oval-fstec"
    try:
        with (base / "active.json").open("rb") as stream:
            digest = json.loads(stream.read(256))["sha256"]
    except (OSError, TypeError, ValueError, KeyError):
        return None
    return read_edition(base / digest) if isinstance(digest, str) and HASH.fullmatch(digest) else None


def resolve(root, profile, digest):
    if not PROFILE.fullmatch(profile) or not HASH.fullmatch(digest):
        raise CatalogError("Укажите идентификатор части ФСТЭК и SHA-256 XML.")
    for directory in sorted((root / "oval-fstec").iterdir()) if (root / "oval-fstec").is_dir() else ():
        if not HASH.fullmatch(directory.name) or not (info := read_edition(directory)):
            continue
        if any(part["profile"] == profile and part["sha256"] == digest for part in info["parts"]):
            with (directory / (profile + ".xml")).open("rb") as stream:
                data = stream.read(oval.MAX_DEFINITIONS_FILE + 1)
            if len(data) > oval.MAX_DEFINITIONS_FILE or sha256(data) != digest:
                raise CatalogError("Сохранённый XML ФСТЭК не совпадает с закреплённой редакцией.")
            return data, {"profile": profile, "source_sha256": info["sha256"], "verification": info["verification"],
                          "xml_signature_verified": False}
    raise CatalogError("Закреплённая редакция OVAL ФСТЭК отсутствует на сервере.")


def fetch(root):
    with TemporaryDirectory(prefix="audit-fstec-oval-") as temporary:
        path = Path(temporary) / "scanoval.zip"
        ca = os.getenv("AUDIT_OVAL_FSTEC_CA_BUNDLE") or os.getenv("AUDIT_SOURCE_CA_BUNDLE")
        if not ca and (curl := catalog.windows_fstec_curl()):
            path.write_bytes(catalog.windows_fstec_document(curl, URL, resumable=True, max_size=MAX_ARCHIVE))
            return import_archive(path, root, official_download=True)
        context = ssl.create_default_context(cafile=ca) if ca else truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            with httpx.Client(verify=context,
                              timeout=httpx.Timeout(90, connect=20), follow_redirects=False) as client:
                with client.stream("GET", URL) as response, path.open("xb") as stream:
                    response.raise_for_status()
                    size = 0
                    for chunk in response.iter_bytes(1024**2):
                        size += len(chunk)
                        if size > MAX_ARCHIVE:
                            raise CatalogError("Ответ источника OVAL ФСТЭК превышает 64 МиБ.")
                        stream.write(chunk)
        except httpx.HTTPError as exc:
            raise CatalogError(f"Источник OVAL ФСТЭК не ответил ({type(exc).__name__}).") from exc
        return import_archive(path, root, official_download=True)
