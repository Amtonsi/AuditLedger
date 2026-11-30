"""Evaluate explicit product criteria from the active BDU catalog."""

import re

from . import windows_audit, windows_platform
from .sources import bdu


WINDOWS_NAMES = {"windows 10", "microsoft windows 10", "windows 10 22h2", "microsoft windows 10 22h2",
                 "windows 10 version 22h2", "windows 10 version 22h2 for x64-based systems"}
BDU_CODE = re.compile(r"BDU:[0-9]{4}-[0-9]+")
PRODUCTS = '$.fields[*] ? (@.name == "vulnerable_software").children[*]'
NAMES = PRODUCTS + '.children[*] ? (@.name == "name").text'


def product(value):
    value = windows_audit.product_key(value)
    return windows_audit.WINDOWS_PRODUCT.lower() if value in WINDOWS_NAMES else value


def publisher(value):
    vendor = windows_audit.publisher(value)
    return "microsoft" if vendor in ("microsoft corp", "майкрософт") else vendor


def selected_names(report):
    profile = windows_platform.from_report(report)
    names = windows_audit.catalog_names(report)
    if profile:
        names |= {f"microsoft {name}" for name in profile.names()}
        if profile.product == windows_audit.WINDOWS_PRODUCT:
            names |= WINDOWS_NAMES
    return names


def cards(db, source, names):
    if "bdu" not in source or not names:
        return []
    return db.execute("""
        SELECT external_id, normalized->>'title' AS title,
               jsonb_path_query_array(normalized, %s::jsonpath) AS products,
               normalized->'cve_ids' AS cve_ids,
               jsonb_path_query_first(normalized, '$.fields[*] ? (@.name == "description").text') AS description,
               jsonb_path_query_first(normalized, '$.fields[*] ? (@.name == "solution").text') AS solution,
               jsonb_path_query_first(normalized, '$.fields[*] ? (@.name == "severity").text') AS level
        FROM catalog_records
        WHERE revision_id = %s AND EXISTS (
            SELECT 1 FROM jsonb_path_query(normalized, %s::jsonpath) AS p
            WHERE lower(btrim(p #>> '{}')) = ANY(%s)
        )
    """, (PRODUCTS, source["bdu"]["id"], NAMES, sorted(names))).fetchall()


def product_fields(card):
    for entry in card.get("products", []):
        row = {field["name"]: field.get("text", "") for field in entry.get("children", [])}
        if row.get("name") and row.get("vendor"):
            yield (product(row["name"]), publisher(row["vendor"])), row


def usable_platform(value, *, system, architecture, application_architectures=()):
    value = value.strip().casefold()
    if value in ("", "-", "не указана", "windows", "microsoft windows"):
        return True
    if required := windows_audit.platform_architecture(value):
        if not system:
            return required in application_architectures if application_architectures else None
        return required == windows_platform.ARCHITECTURES.get(architecture.casefold())
    if any(token in value for token in ("mac", "linux", "android", "ios")):
        return False
    return None


def criterion_architectures(criteria):
    variants = criteria.get("alternatives", [criteria])
    required = {windows_audit.platform_architecture(row.get("platform", "")) for row in variants}
    return set() if None in required else required


def bounds(raw, installed, *, system):
    raw = raw.strip().casefold()
    upper = re.fullmatch(r"(?:(?:от\s+([0-9]+(?:\.[0-9]+){1,3})\s+)?до\s+|<\s*)"
                         r"([0-9]+(?:\.[0-9]+){1,3})(?:\s+(включительно|не включая)|\s*\((не включая)\))?", raw)
    exact = windows_audit.versions(raw)
    if upper:
        lower = windows_audit.versions(upper[1]) if upper[1] else (0, 0, 0, 0)
        parsed = windows_audit.versions(upper[2])
        if lower is None or parsed is None or system and parsed[:3] != installed[:3]:
            return False
        return lower <= installed and (installed < parsed or upper[3] == "включительно" and installed == parsed)
    if exact:
        return exact == installed
    return None


def targets(report):
    result = dict(windows_audit.application_targets(report))
    profile = windows_platform.from_report(report)
    if profile and (version := profile.installed):
        current = ".".join(map(str, version))
        subject = {("microsoft", version): {"name": profile.product, "version": current, "kind": "system",
                                           "evidence": [{"source": "windows_build", "reference": profile.architecture}]}}
        for name in profile.names():
            result[name] = result[f"microsoft {name}"] = subject
        if profile.product == windows_audit.WINDOWS_PRODUCT and profile.architecture == "x64":
            files = windows_audit.section_value(report["audit"]["sections"], "system_files").get("files", [])
            framework = {}
            for item in files:
                if item.get("name", "").casefold() != "system.data.dll":
                    continue
                raw = str(item.get("version", "")).split(" ", 1)[0]
                if found := windows_audit.versions(raw):
                    framework["microsoft", found] = {"name": windows_audit.DOTNET_PRODUCT, "version": raw, "kind": "system_file"}
            if framework:
                result[windows_audit.DOTNET_PRODUCT.lower()] = framework
    return result


def evaluate(report, records):
    subjects = targets(report)
    architecture = report.get("architecture", "")
    evaluated = {}
    for card in records:
        identifier = card["external_id"]
        if not BDU_CODE.fullmatch(identifier):
            continue
        opinions = {}
        for (name, vendor), criteria in product_fields(card):
            for (candidate_vendor, version), installed in subjects.get(name, {}).items():
                if vendor != candidate_vendor:
                    continue
                if name in ("7-zip", "sqlite"):
                    installed = windows_audit.component_evidence(installed, card.get("cve_ids"))
                    if installed is None:
                        continue
                kind = installed.get("kind", "application")
                system = kind == "system"
                platform = usable_platform(criteria.get("platform", ""), system=system, architecture=architecture,
                                           application_architectures=windows_audit.application_architectures(installed))
                version_match = bounds(criteria.get("version", ""), version, system=system)
                key = (product(installed["name"]) if system else name), vendor, version
                prior = opinions.get(key)
                if platform is True and version_match is True and kind != "system_file":
                    matched_criteria = criteria
                    if prior and prior[0] == "direct" and criteria != prior[1]:
                        alternatives = prior[1].get("alternatives", [prior[1]])
                        if criteria not in alternatives:
                            alternatives = [*alternatives, criteria]
                        matched_criteria = {**alternatives[0], "alternatives": alternatives}
                    opinions[key] = ("direct", matched_criteria, installed)
                elif platform is False or version_match is False:
                    if not prior:
                        opinions[key] = ("excluded", criteria, installed)
                elif not prior or prior[0] == "excluded":
                    opinions[key] = ("correlation", criteria, installed)
        evaluated[identifier] = (card, opinions)
    return evaluated


def qualify(references, match, assessed):
    key = product(match["product"]), publisher(match.get("vendor")), windows_audit.product_version(match["version"])
    accepted, rejected = [], []
    for identifier in references:
        card = assessed.get(identifier)
        opinion = card[1].get(key) if card else None
        required = criterion_architectures(opinion[1]) if opinion else set()
        cve_architectures = match.get("range", {}).get("architectures", [])
        incompatible = required and cve_architectures and required.isdisjoint(cve_architectures)
        if opinion and (opinion[0] == "excluded" or incompatible):
            rejected.append(identifier)
        elif opinion:
            accepted.append((identifier, opinion[0]))
        else:
            rejected.append(identifier)
    return accepted, rejected


def unresolved(assessed, represented):
    for identifier, (_, opinions) in assessed.items():
        for (name, vendor, version), (decision, criteria, item) in opinions.items():
            if decision != "correlation" or (identifier, name, vendor, version) in represented:
                continue
            yield {"id": identifier, "source": "bdu", "product": item["name"], "version": item["version"], "vendor": vendor,
                   "scope": "os" if item.get("kind") == "system" else "application", "status": "insufficient",
                   "criteria": [criteria], "reason": "Критерии версии или платформы БДУ требуют уточнения."}


def bdu_only(assessed, represented):
    for identifier, (card, opinions) in assessed.items():
        for (name, vendor, version), (decision, criteria, item) in opinions.items():
            if decision != "direct" or (identifier, name, vendor, version) in represented:
                continue
            scope = "os" if item.get("kind") == "system" else "application"
            required = criterion_architectures(criteria) if scope == "application" else set()
            version_range = {"from": criteria["version"], "until": criteria["version"], "inclusive": True, "raw": criteria["version"]}
            if required:
                version_range["architectures"] = sorted(required)
                item = {**item, "evidence": [e for e in item.get("evidence", [])
                                             if windows_audit.evidence_architecture(e) in required]}
            if alternatives := criteria.get("alternatives"):
                variants = []
                for alternative in alternatives:
                    raw = alternative["version"]
                    variant = {"from": raw, "until": raw, "inclusive": True, "raw": raw}
                    if architecture := windows_audit.platform_architecture(alternative.get("platform", "")):
                        variant["architectures"] = [architecture]
                    variants.append(variant)
                version_range["variants"] = variants
            file_evidence = item.get("evidence", [])
            file_only = item.get("kind") == "file" or bool(file_evidence) and all(
                entry.get("source") == "files" for entry in file_evidence)
            level = str(card.get("level") or "").casefold()
            severity = next((key for key, label in windows_audit.SEVERITY.items()
                             if level.startswith(label.casefold())), "info")
            yield {"id": identifier, "bdu_ids": [identifier], "referenced_cves": [
                cve for cve in card.get("cve_ids") or [] if bdu.CVE_ID.fullmatch(cve)],
                "source": "bdu", "bdu_basis": {identifier: "direct"}, "product": item["name"],
                "scope": scope, "vendor": vendor, "version": item["version"], "title": card.get("title") or identifier,
                "severity": severity, "score": 0, "description": card.get("description") or card.get("title") or "",
                "range": version_range,
                "assignment": {"basis": "windows_build" if scope == "os" else
                               "observed_file" if file_only else "installed_package", "conditional": name == "sqlite"},
                "evidence": "Продукт, издатель, платформа и версия соответствуют критериям карточки БДУ.",
                "version_evidence": windows_audit.version_evidence(item),
                "remediation": card.get("solution") or "Примените меры из карточки БДУ и повторите проверку."}
