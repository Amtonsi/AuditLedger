import io
import re
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile, ZipFile

from defusedxml.ElementTree import iterparse
from defusedxml.common import DefusedXmlException

from .archives import zip_entries
from .base import CatalogError, Record


PAGE = "https://bdu.fstec.ru/vul"
URL = "https://bdu.fstec.ru/files/documents/vulxml.zip"
MAX_XML = 1024**3
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")


def cve_identifiers(element):
    """Читает заявленные источником идентификаторы независимо от диапазона версий."""
    return sorted({value for child in element.findall("identifiers/identifier")
                   if child.get("type") == "CVE"
                   and CVE_ID.fullmatch(value := (child.text or "").strip())})


def recorded_cves(record):
    """Использует типизированные поля, чтобы уже импортированные ревизии работали без повторной публикации."""
    return sorted({child["text"] for field in record.get("fields", []) if field["name"] == "identifiers"
                   for child in field.get("children", []) if child["name"] == "identifier"
                   and child.get("attributes", {}).get("type") == "CVE"
                   and CVE_ID.fullmatch(child.get("text", ""))})


def fields(element):
    return {"name": element.tag, **({"attributes": dict(element.attrib)} if element.attrib else {}),
            **({"text": element.text.strip()} if element.text and element.text.strip() else {}),
            **({"children": [fields(child) for child in element]} if len(element) else {})}


def parse_xml(stream):
    depth = count = 0
    try:
        events = iterparse(stream, events=("start", "end"), forbid_dtd=True,
                           forbid_entities=True, forbid_external=True)
        first = next(events, None)
        if not first or first[1].tag != "vulnerabilities":
            raise CatalogError("Unknown BDU XML root")
        root = first[1]
        declared = root.get("count", "")
        if not re.fullmatch("[1-9][0-9]{0,6}", declared):
            raise CatalogError("Missing or invalid BDU record count")
        for action, element in events:
            if action == "start":
                depth += 1
                if depth > 24 or (depth == 1 and element.tag != "vul"):
                    raise CatalogError("Unsupported or oversized BDU XML structure")
            elif depth == 1:
                external = element.findtext("identifier", "").strip()
                title = element.findtext("name", "").strip()
                if not re.fullmatch(r"BDU:[0-9]{4}-[0-9]+", external) or not title:
                    raise CatalogError("Invalid BDU record")
                content = {"title": title, "fields": [fields(child) for child in element],
                           "cve_ids": cve_identifiers(element)}
                root.remove(element)
                count += 1
                yield Record(external, "vulnerability", content)
                depth -= 1
            else:
                depth -= 1
        if count != int(declared):
            raise CatalogError("BDU XML count differs from header")
    except (ParseError, DefusedXmlException, UnicodeError) as exc:
        raise CatalogError("Malformed or unsafe BDU XML") from exc


def xml_member(archive):
    entries = zip_entries(archive, max_bytes=MAX_XML, max_entries=60, directories=True)
    xml = [member for name, member in entries.items() if name.lower().endswith(".xml")]
    if len(xml) != 1:
        raise CatalogError("Expected one BDU vulnerabilities XML document")
    return xml[0]


def parse(data):
    if not data.startswith(b"PK"):
        yield from parse_xml(io.BytesIO(data))
        return
    try:
        with ZipFile(io.BytesIO(data)) as archive:
            with archive.open(xml_member(archive)) as stream:
                yield from parse_xml(stream)
    except (BadZipFile, EOFError, RuntimeError, NotImplementedError) as exc:
        raise CatalogError("Damaged or unsupported BDU ZIP archive") from exc
