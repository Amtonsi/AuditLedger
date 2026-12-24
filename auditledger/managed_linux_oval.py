"""Формирует факты OVAL о пакетах на основе имеющейся инвентаризации Linux."""

import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Annotated, Literal
from xml.etree.ElementTree import Element, SubElement, tostring

from pydantic import StringConstraints

from . import oval, oval_evaluator, oval_profiles
from .model import sha256
from .node_sources import ProfileDefinitions


D = f"{{{oval.NS['d']}}}"
S = f"{{{oval.NS['s']}}}"
C = f"{{{oval.NS['c']}}}"
LINUX_D = f"{{{oval.NS['d']}#linux}}"
LINUX_S = f"{{{oval.NS['s']}#linux}}"
IND_D = f"{{{oval.NS['d']}#independent}}"
IND_S = f"{{{oval.NS['s']}#independent}}"
PACKAGES = {"rpm": ("rpminfo", "evr_string"), "dpkg": ("dpkginfo", "debian_evr_string")}
RELEASE_PATTERNS = {
    "/etc/os-release": (r'^NAME="(.*)"\s*$', r'^VERSION_ID="?(.*?)"?\s*$'),
    "/etc/astra_version": (r"^([\d+\.]+)$", r"^SE ([\d+\.]+) \(smolensk\)$"),
    "/etc/astra/build_version": (r"^(.+)$",),
    "/etc/astra/hotfix_version": (r"^(.+)$",),
    "/etc/astra_license": (r"^DESCRIPTION=(.+)$",),
}
PACKAGE_NAME = re.compile(r"[A-Za-z0-9_.+-]{1,240}")


class Profile(ProfileDefinitions):
    distribution_id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,40}$")]
    distribution_version: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_.-]{1,40}$")]
    manager: Literal["rpm", "dpkg"]


def package_fields(row, manager):
    evr = row["version"]
    epoch, colon, base = evr.partition(":")
    if not colon:
        epoch, base = "0", evr
    upstream, separator, release = base.rpartition("-")
    if not separator:
        upstream, release = base, ""
    return {"name": row["name"].split(":", 1)[0], "arch": row["architecture"],
            "epoch": epoch, "release": release, "version": upstream,
            "evr": (evr if colon or manager == "dpkg" else "0:" + evr)}


def plain_value(element, operation="equals"):
    return (element.text or "") if element is not None and not len(element) and (
        element.get("operation", "equals") == operation and not element.get("var_ref")) else None


def release_values(obj, report):
    fields = {element.tag.removeprefix(IND_D): element for element in obj}
    directory, filename = plain_value(fields.get("path")), plain_value(fields.get("filename"))
    path = plain_value(fields.get("filepath")) or (directory + "/" + filename if directory and filename else "")
    pattern = plain_value(fields.get("pattern"), "pattern match")
    if (set(fields) - {"filepath", "path", "filename", "pattern", "behaviors", "instance"}
            or pattern not in RELEASE_PATTERNS.get(path, ()) or plain_value(fields.get("instance")) != "1"):
        return None
    lines = report.get("release_facts", {}).get(path)
    if lines is None:
        return None
    rows = []
    for line in lines:
        if match := re.fullmatch(pattern, line, flags=re.ASCII):
            parent, _, name = path.rpartition("/")
            rows.append({"filepath": path, "path": parent, "filename": name, "pattern": pattern,
                         "instance": str(len(rows) + 1), "text": match.group(0), "subexpression": match.group(1)})
    return rows[:1] or None


def characteristics(definitions, report, facts_at):
    root = Element(f"{S}oval_system_characteristics")
    generator = SubElement(root, f"{S}generator")
    for name, value in (("product_name", "AuditLedger"), ("schema_version", "5.11.1"), ("timestamp", facts_at)):
        SubElement(generator, f"{C}{name}").text = value
    system = SubElement(root, f"{S}system_info")
    for key, value in (("os_name", report.get("distribution", report["os"])), ("os_version", report["release"]),
                       ("architecture", report["architecture"]), ("primary_host_name", report["host"])):
        SubElement(system, f"{S}{key}").text = value
    SubElement(system, f"{S}interfaces")
    collected = SubElement(root, f"{S}collected_objects")
    items = SubElement(root, f"{S}system_data")
    manager = report["manager"]
    kind, datatype = PACKAGES[manager]
    packages = defaultdict(list)
    incomplete = {"software_unavailable", "software_truncated"} & set(report.get("warnings", ()))
    for row in report["software"]:
        entry = package_fields(row, manager)
        if not PACKAGE_NAME.fullmatch(entry["name"]) or not entry["version"] or not entry["epoch"].isdigit():
            incomplete = True
        packages[entry["name"]].append(entry)
    emitted = {}
    for obj in definitions.findall(f"{D}objects/*"):
        namespace, _, object_name = obj.tag.rpartition("}")
        fact_ns = LINUX_S if namespace + "}" == LINUX_D else IND_S
        rows = None
        if obj.tag == f"{LINUX_D}{kind}_object" and len(obj) == 1 and not incomplete:
            name = plain_value(obj.find(f"{LINUX_D}name"))
            if name and PACKAGE_NAME.fullmatch(name):
                rows = packages.get(name, [])
        elif obj.tag == f"{IND_D}family_object" and len(obj) == 0:
            rows = [{"family": "unix"}]
        elif obj.tag == f"{IND_D}textfilecontent54_object":
            rows = release_values(obj, report)
        if rows is None:
            continue
        record = SubElement(collected, f"{S}object", id=obj.attrib["id"], version=obj.attrib["version"],
                            flag="complete" if rows else "does not exist")
        for fields in rows:
            item_kind = "textfilecontent" if object_name == "textfilecontent54_object" else object_name.removesuffix("_object")
            item_tag = f"{fact_ns}{item_kind}_item"
            key = (item_tag, tuple(fields.items()))
            if key not in emitted:
                item_id = emitted[key] = str(len(emitted) + 1)
                item = SubElement(items, item_tag, id=item_id, status="exists")
                for field, value in fields.items():
                    if value:
                        attrs = {"datatype": datatype} if field == "evr" else (
                            {"datatype": "int"} if field == "instance" else {})
                        SubElement(item, f"{fact_ns}{field}", attrs).text = value
            SubElement(record, f"{S}reference", item_ref=emitted[key])
    return tostring(root, encoding="utf-8", xml_declaration=True)


def evaluate(report, profile, root):
    raw, signature = oval_profiles.resolve(root, profile.profile, profile.sha256, "linux")
    definitions = oval_evaluator.definitions_document(raw)
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    facts = characteristics(definitions, report, timestamp)
    xml, results = oval_evaluator.evaluate(facts, raw, platform="linux")
    results["evaluation"]["signature"] = signature
    results["profile"] = profile.profile
    results["results_sha256"] = sha256(xml)
    return results
