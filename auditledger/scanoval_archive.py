"""Импортирует подписанные правила Astra Linux SE 1.8 из локального комплекта ScanOVAL APT."""

import gzip
import io
import json
import lzma
import re
import tarfile
import tempfile
import zlib
from collections import Counter
from pathlib import Path

from . import node_sources, oval, oval_evaluator
from .model import sha256
from .sources.base import CatalogError


MIB = 1024 * 1024
REPO = "scanoval-astra-1.8_x86-64-repo"
RELEASE = r"[a-zA-Z0-9.:+~_-]+"
CONTENT = rf"{REPO}/pool/content/s/scanoval-content-astra1\.8/scanoval-content-astra1\.8_{RELEASE}_amd64\.deb"
APPLICATION = rf"{REPO}/pool/main/s/scanoval/scanoval_{RELEASE}_amd64\.deb"
RULES = "AstraSE18VulnsOVAL.xml"
KEY = "pubkey.pem"
DIRECTIVES = "oval-directives.xml"


def unpack(data, compression, limit):
    if compression == "gz":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
            plain = compressed.read(limit + 1)
    else:
        compressed = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 * MIB)
        plain = compressed.decompress(data, max_length=limit + 1)
        if not compressed.eof or compressed.unused_data:
            raise CatalogError("Некорректный или слишком большой архив XZ.")
    if len(plain) > limit:
        raise CatalogError("Превышен лимит распаковки архива ScanOVAL.")
    return plain


def read_members(data, patterns):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for index, member in enumerate(archive):
            if index >= 4096:
                raise CatalogError("В архиве ScanOVAL слишком много записей.")
            name = member.name.removeprefix("./")
            for key, (pattern, limit) in patterns.items():
                if not re.fullmatch(pattern, name):
                    continue
                if key in files or not member.isfile() or member.issparse() or not 0 < member.size <= limit:
                    raise CatalogError(f"Недопустимая или повторная запись ScanOVAL: {key}.")
                with archive.extractfile(member) as stream:
                    files[key] = stream.read()
    if files.keys() != patterns.keys():
        raise CatalogError("В комплекте ScanOVAL отсутствуют требуемые файлы.")
    return files


def deb_data(package, limit):
    if not package.startswith(b"!<arch>\n"):
        raise CatalogError("Ожидается пакет Debian (.deb).")
    data = None
    offset = 8
    while offset < len(package):
        header = package[offset:offset + 60]
        size = header[48:58].strip()
        if not size.isdigit() or header[58:] != b"`\n":
            raise CatalogError("Некорректный заголовок пакета Debian.")
        name = header[:16].strip().rstrip(b"/")
        start = offset + 60
        end = start + int(size)
        offset = end + int(size) % 2
        if offset > len(package):
            raise CatalogError("Оборванный пакет Debian.")
        if name in (b"data.tar.gz", b"data.tar.xz"):
            if data is not None:
                raise CatalogError("Пакет Debian содержит повторный архив данных.")
            data = unpack(package[start:end], name[-2:].decode("ascii"), limit)
    if data is None:
        raise CatalogError("В пакете Debian отсутствует поддерживаемый архив данных.")
    return data


def import_astra18(archive, directory, fingerprint):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint):
        raise CatalogError("Укажите ожидаемый SHA-256 открытого ключа SPKI.")
    with archive.open("rb") as stream:
        source = stream.read(12 * MIB + 1)
    if len(source) > 12 * MIB:
        raise CatalogError("Входной архив ScanOVAL превышает 12 МиБ.")
    try:
        packages = read_members(unpack(source, "gz", 24 * MIB),
                                {"content": (CONTENT, 8 * MIB), "application": (APPLICATION, 4 * MIB)})
        rules = read_members(deb_data(packages["content"], 64 * MIB), {
            RULES: (rf"var/lib/scanoval/data/{re.escape(RULES)}", oval.MAX_DEFINITIONS_FILE),
            RULES + ".sig": (rf"var/lib/scanoval/data/{re.escape(RULES)}\.sig", 8 * 1024),
        })
        public_key = read_members(deb_data(packages["application"], 8 * MIB), {
            KEY: (r"etc/scanoval/pubkey\.pem", 16 * 1024),
        })[KEY]
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, lzma.LZMAError, zlib.error) as exc:
        raise CatalogError("Не удалось прочитать архив ScanOVAL для Astra Linux SE 1.8.") from exc
    verification = node_sources.verify_definitions(rules[RULES], rules[RULES + ".sig"], public_key, fingerprint)
    root = oval_evaluator.definitions_document(rules[RULES])
    definitions = root.findall("d:definitions/d:definition", oval.NS)
    if not 1 <= len(definitions) <= oval.MAX_DEFINITIONS:
        raise CatalogError("Число определений ScanOVAL вне допустимого диапазона.")
    directory = directory.expanduser().absolute()
    settings = node_sources.SignedDefinitions(path=str(directory / RULES), signature=str(directory / (RULES + ".sig")),
                                              public_key=str(directory / KEY), spki_sha256=verification["spki_sha256"])
    report = {
        "archive_sha256": sha256(source),
        "definitions_sha256": sha256(rules[RULES]),
        "schema": root.findtext("d:generator/c:schema_version", namespaces=oval.NS),
        "rules_timestamp": root.findtext("d:generator/c:timestamp", namespaces=oval.NS),
        "definition_classes": dict(Counter(item.get("class", "unknown") for item in definitions)),
        "verification": verification,
        "directives": str(directory / DIRECTIVES),
        "definitions": {"linux": settings.model_dump()},
    }
    if directory.exists() or directory.is_symlink():
        raise CatalogError("Выберите новый каталог для редакции правил ScanOVAL.")
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".scanoval-", dir=directory.parent) as temporary:
        staging = Path(temporary) / "release"
        staging.mkdir()
        for filename, data in {**rules, KEY: public_key}.items():
            (staging / filename).write_bytes(data)
        (staging / DIRECTIVES).write_bytes(oval_evaluator.compact_directives(root))
        (staging / "import.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        staging.rename(directory)
    return report
