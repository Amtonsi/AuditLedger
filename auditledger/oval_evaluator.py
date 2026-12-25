"""Выполняет определения OVAL по уже собранным характеристикам системы."""

import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from xml.etree.ElementTree import Element, ParseError, SubElement, tostring

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException

from . import oval, oval_altex
from .model import sha256
from .node_sources import SourceError
from .sources.base import CatalogError


TIMEOUT = 45
DIRECTIVES_NS = "http://oval.mitre.org/XMLSchema/oval-directives-5"
HEAVY_EVALUATION = BoundedSemaphore(1)


def require_document(data, tag, message, limit=oval.MAX_RESULTS_FILE):
    if not 0 < len(data) <= limit:
        raise CatalogError(message)
    try:
        root = fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ParseError, DefusedXmlException, ValueError, LookupError) as exc:
        raise CatalogError(message) from exc
    if root.tag != tag or next(root.iter("{http://www.w3.org/2001/XInclude}include"), None) is not None:
        raise CatalogError(message)
    return root


def definitions_document(data):
    return require_document(data, f"{{{oval.NS['d']}}}oval_definitions",
                            "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
                            oval.MAX_DEFINITIONS_FILE)


def characteristics_document(data):
    return require_document(data, f"{{{oval.NS['s']}}}oval_system_characteristics",
                            "Файл узла должен содержать OVAL System Characteristics без внешних включений.")


_DEPENDENCY = re.compile(
    r'Variable Processor: Object with object_ref="(oval:[A-Za-z0-9_.-]{1,110}:obj:[1-9][0-9]{0,17})" '
    r'has invalid status: "(does not exist|error)"\.'
)


def collection_links(objects, flags):
    # Only count links corroborated by the export. Never pass a collector's
    # text into an OVAL decision or render it in the report.
    status = {}
    for (identifier, _), states in flags.items():
        status[identifier] = next(iter(states)) if len(states) == 1 and identifier not in status else None
    links = defaultdict(set)
    for row in objects:
        if row.get("flag") != "error":
            continue
        for message in row.findall("s:message", oval.NS):
            for line in (message.text or "").splitlines():
                match = _DEPENDENCY.fullmatch(line.strip())
                if match and match[1] != row.get("id") and status.get(match[1]) == match[2]:
                    links[(row.get("id"), row.get("version"))].add(match[2])
    return links


def gap_kind(name):
    return {
        "registry_object": "registry", "file_object": "file", "service_object": "service",
        "variable_object": "variable", "textfilecontent54_object": "text",
        "textfilecontent_object": "text", "xmlfilecontent_object": "xml",
        "cmdlet_object": "cmdlet", "environmentvariable_object": "environment",
        "environmentvariable58_object": "environment", "appxapplication_object": "appx",
        "wmi57_object": "wmi",
    }.get(name, "other")


def coverage(definitions, characteristics):
    objects = characteristics.findall("s:collected_objects/s:object", oval.NS)
    flags = defaultdict(set)
    for row in objects:
        flags[(row.get("id"), row.get("version"))].add(row.get("flag"))
    counts, missing = Counter(), []
    reasons = dict.fromkeys(("confirmed_absent", "not_applicable", "error", "not_collected", "partial",
                             "mentions_absence", "mentions_error"), 0)
    links = collection_links(objects, flags)
    gaps = Counter()
    windows = False
    for obj in definitions.findall("d:objects/*", oval.NS):
        windows |= obj.tag.startswith(oval_altex.WIN_DEF)
        identity = (obj.get("id"), obj.get("version"))
        statuses = flags.get(identity)
        status = "missing" if not statuses else ("available" if statuses <= {
            "complete", "does not exist", "not applicable"} else "incomplete")
        counts[status] += 1
        # Count once per definition object, including when several variable
        # instances failed differently. Explicit errors take precedence.
        if status != "available":
            gaps[gap_kind(obj.tag.rsplit("}", 1)[-1])] += 1
        if status == "incomplete":
            reason = "error" if "error" in statuses else (
                "not_collected" if "not collected" in statuses else "partial")
            reasons[reason] += 1
            if reason == "error":
                linked = links.get(identity, ())
                reasons["mentions_absence"] += int("does not exist" in linked)
                reasons["mentions_error"] += int("error" in linked)
        elif statuses == {"does not exist"}:
            reasons["confirmed_absent"] += 1
        elif statuses == {"not applicable"}:
            reasons["not_applicable"] += 1
        if status != "available" and len(missing) < 100:
            missing.append({"id": identity[0], "version": identity[1], "status": status})
    summary = {"available": counts["available"], "incomplete": counts["incomplete"],
               "missing": counts["missing"], "examples": missing}
    if windows:
        summary["diagnostics"] = {**reasons, "gaps": dict(sorted(gaps.items()))}
    return summary


def compact_directives(definitions):
    version = definitions.findtext("d:generator/c:schema_version", default="", namespaces=oval.NS).strip()
    if not re.fullmatch(r"5(?:\.[0-9]{1,3}){1,3}", version):
        version = "5.11.1"
    root = Element(f"{{{DIRECTIVES_NS}}}oval_directives")
    generator = SubElement(root, f"{{{DIRECTIVES_NS}}}generator")
    for name, value in (("product_name", "AuditLedger"), ("schema_version", version),
                        ("timestamp", datetime.now(timezone.utc).isoformat(timespec="seconds"))):
        SubElement(generator, f"{{{oval.NS['c']}}}{name}").text = value
    directives = SubElement(root, f"{{{DIRECTIVES_NS}}}directives", include_source_definitions="false")
    for status in oval.RESULT_LABELS:
        name = "definition_" + status.replace(" ", "_")
        SubElement(directives, f"{{{oval.NS['r']}}}{name}", reported="true",
                   content="full" if status == "true" else "thin")
    return tostring(root, encoding="utf-8", xml_declaration=True)


def openscap_results(facts, rules, definitions_root):
    executable = shutil.which("oscap")
    if executable is None:
        raise SourceError("На сервере не найден OpenSCAP (oscap).", 503)
    try:
        with tempfile.TemporaryDirectory(prefix="auditledger-oval-") as directory:
            root = Path(directory)
            definitions, characteristics, results, directives = (
                root / item for item in ("definitions.xml", "facts.xml", "results.xml", "directives.xml"))
            definitions.write_bytes(rules)
            characteristics.write_bytes(facts)
            directives.write_bytes(compact_directives(definitions_root))
            process = subprocess.run(
                [executable, "oval", "analyse", "--directives", str(directives),
                 "--results", str(results), str(definitions), str(characteristics)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=root,
                env={key: value for key, value in os.environ.items()
                     if key.upper() in {"SYSTEMROOT", "WINDIR", "LANG", "LC_ALL"}},
                check=False, timeout=TIMEOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if process.returncode != 0 or not results.is_file():
                raise CatalogError("OpenSCAP не смог обработать определения или характеристики узла.")
            with results.open("rb") as handle:
                return handle.read(oval.MAX_RESULTS_FILE + 1)
    except subprocess.TimeoutExpired as exc:
        raise SourceError("OVAL-проверка не завершилась за отведённое время.", 504) from exc
    except OSError as exc:
        raise SourceError("Не удалось запустить OpenSCAP или обработать его временные файлы.", 503) from exc


def recorded_results(characteristics, definitions, product, *, identifiers=None):
    engine = oval_altex.Evaluation(definitions, characteristics)
    ns = f"{{{oval.NS['r']}}}"
    common = f"{{{oval.NS['c']}}}"
    document = Element(f"{ns}oval_results")
    generator = SubElement(document, f"{ns}generator")
    SubElement(generator, f"{common}product_name").text = product
    timestamp = "seconds" if identifiers is None else "microseconds"
    SubElement(generator, f"{common}timestamp").text = datetime.now(timezone.utc).isoformat(timespec=timestamp)
    system = SubElement(SubElement(document, f"{ns}results"), f"{ns}system")
    results = SubElement(system, f"{ns}definitions")
    provenance = {}
    if len(engine.definitions) > oval.MAX_DEFINITIONS:
        raise CatalogError("Слишком много определений OVAL.")
    selected = engine.definitions if identifiers is None else identifiers
    for identifier in selected:
        definition = engine.definitions[identifier]
        status, details = engine.definition(identifier)
        SubElement(results, f"{ns}definition", definition_id=identifier, version=definition.get("version", ""),
                   result=status)
        provenance[identifier] = [item for item in details if oval.TEST_ID.fullmatch(item["id"])]
    return tostring(document, encoding="utf-8", xml_declaration=True), provenance


def evaluate(facts, rules, *, platform=None):
    if len(rules) > 48 * 1024**2:
        with HEAVY_EVALUATION:
            return evaluate_documents(facts, rules, platform)
    return evaluate_documents(facts, rules, platform)


def evaluate_documents(facts, rules, platform):
    characteristics_root = characteristics_document(facts)
    definitions_root = definitions_document(rules)
    facts_coverage = coverage(definitions_root, characteristics_root)
    mode = ""
    if oval_altex.configured(definitions_root):
        mode, product = "altex-recorded", "AuditLedger ALTEX"
    elif platform == "windows" or (platform is None and oval_altex.has_windows_tests(definitions_root)
                                  and shutil.which("oscap") is None):
        mode, product = "windows-recorded", "AuditLedger Windows OVAL"
    if mode:
        data, provenance = recorded_results(characteristics_root, definitions_root, product)
    else:
        standard_facts = (tostring(characteristics_root, encoding="utf-8", xml_declaration=True)
                          if oval_altex.remove_custom_items(characteristics_root) else facts)
        data = openscap_results(standard_facts, rules, definitions_root)
    report = oval.parse(data, definitions_root)
    if mode:
        for row in (*report["results"], *report["policy_results"]):
            row["tests"] = provenance[row["id"]]
    info = characteristics_root.find("s:system_info", oval.NS)
    if info is not None:
        report.update(oval.system_metadata(info))
    report["evaluation"] = {"facts_sha256": sha256(facts), "definitions_sha256": sha256(rules),
                            "facts_at": oval.label(characteristics_root.findtext("s:generator/c:timestamp",
                                                                                 namespaces=oval.NS), 64)}
    if any(facts_coverage[key] for key in ("available", "incomplete", "missing")):
        report["evaluation"]["coverage"] = facts_coverage
    if mode:
        report["evaluation"]["mode"] = mode
    return data, report
