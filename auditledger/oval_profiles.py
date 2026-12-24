"""Версионированные определения OVAL для Windows и Linux от доверенных издателей."""

import bz2
import gzip
import os
import re
import shutil
import ssl
from collections import Counter
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

import httpx
import truststore

from . import oval, oval_evaluator
from .model import canonical, sha256
from .sources import signatures
from .sources.archives import zip_entries
from .sources.base import CatalogError, json_document


MANIFEST = "oval.json"
DEFINITIONS = "definitions.xml"
MEMBERS = {MANIFEST, DEFINITIONS, signatures.NAME}
PROFILE = r"[a-z0-9][a-z0-9_-]{0,62}"

PRESETS = {
    **{f"ubuntu-{codename}": f"https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.usn.oval.xml.bz2"
       for codename in ("jammy", "noble")},
    **{f"debian-{codename}": f"https://www.debian.org/security/oval/oval-definitions-{codename}.xml.bz2"
       for codename in ("bookworm", "trixie")},
    **{f"rhel-{version}": f"https://security.access.redhat.com/data/oval/v2/RHEL{version}/rhel-{version}.oval.xml.bz2"
       for version in (8, 9)},
    "sles-15": "https://ftp.suse.com/pub/projects/security/oval/suse.linux.enterprise.15-patch.xml.bz2",
}


def definitions(raw):
    root = oval_evaluator.definitions_document(raw)
    counts = Counter(item.get("class", "unknown") for item in root.findall("d:definitions/d:definition", oval.NS))
    if not 1 <= sum(counts.values()) <= oval.MAX_DEFINITIONS:
        raise CatalogError("Число определений OVAL выходит за пределы поддерживаемого диапазона.")
    return counts, root.findtext("d:generator/c:timestamp", namespaces=oval.NS)


def unpack(raw):
    try:
        wrapper = bz2.BZ2File if raw.startswith(b"BZh") else gzip.GzipFile if raw.startswith(b"\x1f\x8b") else None
        if wrapper:
            with wrapper(BytesIO(raw)) as stream:
                return stream.read(oval.MAX_DEFINITIONS_FILE + 1)
    except (OSError, EOFError) as exc:
        raise CatalogError("Не удалось распаковать определения OVAL.") from exc
    return raw


def pack(profile, platform, raw, output, *, origin="local"):
    if not re.fullmatch(PROFILE, profile) or platform not in {"windows", "linux"}:
        raise CatalogError("Недопустимый идентификатор профиля OVAL или платформа.")
    raw = unpack(raw)
    counts, stamp = definitions(raw)
    manifest = canonical({"format": 1, "profile": profile, "platform": platform, "sha256": sha256(raw),
                          "origin": origin, "records": sum(counts.values()), "rules_timestamp": stamp})
    signature = signatures.signed_manifest(manifest, key_env="AUDIT_OVAL_SIGNING_KEY")
    if signature is None:
        raise CatalogError("Для подготовки профиля требуется AUDIT_OVAL_SIGNING_KEY.")
    with TemporaryDirectory(prefix=".oval-", dir=output.absolute().parent) as temp:
        stage = Path(temp) / "profile.zip"
        with ZipFile(stage, "w", compression=ZIP_DEFLATED) as archive:
            for name, data in ((MANIFEST, manifest), (DEFINITIONS, raw), (signatures.NAME, signature)):
                archive.writestr(name, data)
        stage.replace(output)
    return json_document(manifest)


def fetch(profile, output):
    url = PRESETS[profile]
    raw = bytearray()
    with httpx.Client(verify=truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
                      timeout=httpx.Timeout(40, connect=12), follow_redirects=False) as client:
        try:
            with client.stream("GET", url) as response:
                response.raise_for_status()
                for part in response.iter_bytes(1024**2):
                    raw.extend(part)
                    if len(raw) > oval.MAX_DEFINITIONS_FILE:
                        raise CatalogError("Пакет издателя превышает лимит загрузки OVAL.")
        except httpx.HTTPError as exc:
            raise CatalogError(f"Источник OVAL не ответил ({type(exc).__name__}).") from exc
    return pack(profile, "linux", bytes(raw), output, origin=url)


def verified(path):
    try:
        with ZipFile(path) as archive:
            entries = zip_entries(archive, max_entries=3, max_bytes=oval.MAX_DEFINITIONS_FILE + 16 * 1024)
            if entries.keys() != MEMBERS or any(entries[key].file_size > 8192 for key in (MANIFEST, signatures.NAME)):
                raise CatalogError("Пакет профиля OVAL должен содержать XML, манифест и подпись.")
            manifest, signature = archive.read(MANIFEST), archive.read(signatures.NAME)
            signer = signatures.verify(manifest, signature, trust_env="AUDIT_OVAL_TRUST_DIR", required=True)
            info = json_document(manifest)
            if (not isinstance(info, dict) or info.get("format") != 1 or
                    not isinstance(info.get("profile"), str) or not re.fullmatch(PROFILE, info["profile"]) or
                    info.get("platform") not in ("windows", "linux")):
                raise CatalogError("Некорректные метаданные профиля OVAL.")
            raw = archive.read(DEFINITIONS)
            if len(raw) > oval.MAX_DEFINITIONS_FILE or info.get("sha256") != sha256(raw):
                raise CatalogError("XML профиля OVAL не соответствует подписанному манифесту.")
            return info, raw, signer
    except (BadZipFile, NotImplementedError, EOFError) as exc:
        raise CatalogError("Архив профиля OVAL повреждён.") from exc


def install(path, root):
    info, data, _ = verified(path)
    counts, _ = definitions(data)
    base = root / "oval-profiles" / info["profile"]
    base.mkdir(parents=True, exist_ok=True)
    destination = base / (info["sha256"] + ".zip")
    with TemporaryDirectory(prefix=".oval-", dir=base) as temp:
        stage = Path(temp) / "profile.zip"
        shutil.copyfile(path, stage)
        current, _, _ = verified(stage)
        if current != info:
            raise CatalogError("Профиль OVAL изменился при копировании.")
        try:
            os.link(stage, destination)
        except FileExistsError:
            installed, _, _ = verified(destination)
            if installed != info:
                raise CatalogError("Такая редакция OVAL уже размещена с другими метаданными.")
        metadata = Path(temp) / "edition.json"
        metadata.write_bytes(canonical({**info, "records": sum(counts.values())}))
        metadata.replace(destination.with_suffix(".json"))
    return {**info, "records": sum(counts.values())}


def installed(root):
    editions = []
    for item in sorted((root / "oval-profiles").glob("*/*.json")):
        if not item.with_suffix(".zip").is_file():
            continue
        try:
            with item.open("rb") as handle:
                info = json_document(handle.read(8192))
            editions.append(info)
        except (OSError, CatalogError):
            continue
    return editions


def resolve(root, profile, digest, platform):
    from . import oval_fstec

    if platform == "windows" and oval_fstec.PROFILE.fullmatch(profile):
        return oval_fstec.resolve(root, profile, digest)
    path = root / "oval-profiles" / profile / (digest + ".zip")
    info, rules, signer = verified(path)
    if (info["profile"], info["sha256"], info["platform"]) != (profile, digest, platform):
        raise CatalogError("Редакция или платформа правил OVAL не соответствует источнику.")
    return rules, {"algorithm": "Ed25519", "sha256": signer, "profile": profile}
