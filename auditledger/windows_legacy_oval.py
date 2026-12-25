"""Оценивает через OVAL сведения о версиях файлов Microsoft для устаревших версий Windows."""

import re
from ntpath import isabs, normcase
from xml.etree.ElementTree import Element, SubElement, tostring

from . import oval, oval_evaluator, windows_platform


DEFS = f"{{{oval.NS['d']}}}"
FACTS = f"{{{oval.NS['s']}}}"
COMMON = f"{{{oval.NS['c']}}}"
DEF_WIN = f"{{{oval.NS['d']}#windows}}"
FACT_WIN = f"{{{oval.NS['s']}#windows}}"
IDENTITY = "oval:org.auditledger.legacy"
VERSION = re.compile(r"([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:\s+.*)?")
BULLETINS = (
    {"number": 67, "year": 2008, "kb": "KB958644", "cve": "CVE-2008-4250", "severity": "critical",
     "path": "System32\\netapi32.dll", "title": "Уязвимость службы Server в Windows",
     "file_versions": {"xp2": 3462, "xp3": 5694, "nt52sp1": 3229, "nt52sp2": 4392},
     "file_source": "https://support.microsoft.com/en-us/servicing/os/windows-server/2018/04/ms08-067-vulnerability-in-server-service-could-allow-remote-code-execution"},
    {"number": 68, "year": 2008, "kb": "KB957097", "cve": "CVE-2008-4037", "severity": "high",
     "path": "System32\\drivers\\mrxsmb.sys", "title": "Уязвимость клиента SMB в Windows",
     "file_versions": {"xp2": 3467, "xp3": 5700, "nt52sp1": 3206, "nt52sp2": 4369},
     "replaced_by": {"xp2": ("KB978251", "KB980232"), "xp3": ("KB978251", "KB980232"),
                     "nt52sp2": ("KB978251", "KB980232")},
     "file_source": "https://support.microsoft.com/en-us/servicing/os/windows-server/2018/04/ms08-068-vulnerability-in-smb-could-allow-remote-code-execution"},
    {"number": 20, "year": 2010, "kb": "KB980232", "cve": "CVE-2010-0269", "severity": "critical",
     "path": "System32\\drivers\\mrxsmb.sys", "title": "Уязвимость выделения памяти в клиенте SMB",
     "file_versions": {"xp2": 3675, "xp3": 5944},
     "file_source": "https://support.microsoft.com/en-us/servicing/os/windows/2017/01/ms10-020-vulnerabilities-in-smb-client-could-allow-remote-code-execution"},
)


def service_branch(profile):
    sp = profile.service_pack
    if profile.family == "Windows XP" and sp in (2, 3):
        return ("xp2", 2180, 5512) if sp == 2 else ("xp3", 5512, None)
    if profile.family in ("Windows XP Professional x64", "Windows Server 2003", "Windows Server 2003 R2"):
        if sp in (1, 2):
            return ("nt52sp1", 1830, 3959) if sp == 1 else ("nt52sp2", 3959, None)
    return None


def observed_file(rows, path, profile, limits):
    candidates = [row for row in rows if isinstance(row, dict)
                  and str(row.get("relative_path", "")).casefold() == path.casefold()]
    if len(candidates) != 1:
        return None
    row = candidates[0]
    physical = row.get("path")
    match = VERSION.fullmatch(str(row.get("version", "")))
    if (not isinstance(physical, str) or not isabs(physical) or physical.startswith("\\\\")
            or not normcase(physical).endswith("\\" + normcase(path)) or not match):
        return None
    version = tuple(map(int, match.groups()))
    low, high = limits
    if version[:3] != profile.build or version[-1] < low or (high is not None and version[-1] >= high):
        return None
    return physical, version


def evaluate(report, rows):
    profile = windows_platform.from_report(report)
    branch = service_branch(profile) if profile else None
    if not branch:
        return None, []
    cohort, low, high = branch
    definitions = Element(f"{DEFS}oval_definitions")
    defs, tests, objects, states = [SubElement(definitions, f"{DEFS}{name}")
                                   for name in ("definitions", "tests", "objects", "states")]
    facts = Element(f"{FACTS}oval_system_characteristics")
    info = SubElement(facts, f"{FACTS}system_info")
    SubElement(info, f"{FACTS}os_name").text = report.get("os") or profile.family
    SubElement(info, f"{FACTS}os_version").text = ".".join(map(str, profile.build))
    SubElement(info, f"{FACTS}architecture").text = profile.architecture
    SubElement(info, f"{FACTS}primary_host_name").text = report.get("host", "")
    collected, items = (SubElement(facts, f"{FACTS}{tag}") for tag in ("collected_objects", "system_data"))
    by_definition = {}
    for rule in BULLETINS:
        if cohort not in rule["file_versions"]:
            continue
        number, path = rule["number"], rule["path"]
        identifier, test_id, obj_id, state_id = (f"{IDENTITY}:{kind}:{number}" for kind in ("def", "tst", "obj", "ste"))
        fixed = (*profile.build, rule["file_versions"][cohort])
        year = rule["year"]
        bulletin = f"https://learn.microsoft.com/en-us/security-updates/securitybulletins/{year}/ms{year % 100:02}-{number:03}"
        definition = SubElement(defs, f"{DEFS}definition", id=identifier, version="1", **{"class": "vulnerability"})
        meta = SubElement(definition, f"{DEFS}metadata")
        SubElement(meta, f"{DEFS}title").text = rule["title"]
        affected = SubElement(meta, f"{DEFS}affected", family="windows")
        SubElement(affected, f"{DEFS}platform").text = f"{profile.family} SP{profile.service_pack} {profile.architecture}"
        SubElement(meta, f"{DEFS}reference", source="CVE", ref_id=rule["cve"], ref_url=bulletin)
        SubElement(meta, f"{DEFS}description").text = "Сопоставление версии системного файла с бюллетенем производителя."
        SubElement(SubElement(definition, f"{DEFS}criteria"), f"{DEFS}criterion",
                   test_ref=test_id, comment="Версия файла ниже подтверждённого исправления")
        test = SubElement(tests, f"{DEF_WIN}file_test", id=test_id, version="1",
                          check="all", check_existence="at_least_one_exists", comment=path)
        SubElement(test, f"{DEF_WIN}object", object_ref=obj_id)
        SubElement(test, f"{DEF_WIN}state", state_ref=state_id)
        obj = SubElement(objects, f"{DEF_WIN}file_object", id=obj_id, version="1")
        state = SubElement(states, f"{DEF_WIN}file_state", id=state_id, version="1")
        fixed_text = ".".join(map(str, fixed))
        SubElement(state, f"{DEF_WIN}version", datatype="version", operation="less than").text = fixed_text
        observed = observed_file(rows, path, profile, (low, high))
        relevant_kbs = (rule["kb"], *rule.get("replaced_by", {}).get(cohort, ()))
        conflicting = observed and observed[1] < fixed and any(kb in report.get("updates", []) for kb in relevant_kbs)
        usable = observed and not conflicting
        SubElement(obj, f"{DEF_WIN}filepath").text = observed[0] if observed else path
        field = SubElement(collected, f"{FACTS}object", id=obj_id, version="1",
                           flag="complete" if usable else "not collected")
        if usable:
            physical, version = observed
            item = SubElement(items, f"{FACT_WIN}file_item", id=str(number), status="exists")
            SubElement(item, f"{FACT_WIN}filepath").text = physical
            SubElement(item, f"{FACT_WIN}version", datatype="version").text = ".".join(map(str, version))
            SubElement(field, f"{FACTS}reference", item_ref=str(number))
            by_definition[identifier] = {
                "id": rule["cve"], "oval_id": identifier, "source": "cve", "scope": "os", "vendor": "microsoft",
                "product": profile.product, "title": rule["title"], "version": ".".join(map(str, version)),
                "severity": rule["severity"], "score": 0, "bdu_ids": [], "advisories": [bulletin, rule["file_source"]],
                "evidence": f"{profile.family} SP{profile.service_pack} {profile.architecture} · {physical} · {rule['kb']}",
                "range": {"from": ".".join(map(str, (*profile.build, low))), "until": fixed_text, "inclusive": False},
                "version_evidence": [{"source": "files", "reference": physical, "version": ".".join(map(str, version))}],
                "assignment": {"basis": "system_file", "conditional": True},
                "remediation": f"Проверьте установку {rule['kb']} или заменяющего исправления по бюллетеню Microsoft.",
            }
    _, assessment = oval_evaluator.evaluate(tostring(facts, encoding="utf-8"), tostring(definitions, encoding="utf-8"),
                                           platform="windows")
    matches = [by_definition[row["id"]] for row in assessment["results"]
               if oval.is_vulnerability(row) and row["result"] == "true" and row["id"] in by_definition]
    return assessment, matches


def merge_findings(matches, oval_matches):
    existing = {(item["id"], item["scope"]): item for item in matches}
    for evidence in oval_matches:
        key = (evidence["id"], evidence["scope"])
        if item := existing.get(key):
            item["oval_id"] = evidence["oval_id"]
            item["version_evidence"] = item.get("version_evidence", []) + evidence["version_evidence"]
            item["advisories"] = list(dict.fromkeys(item.get("advisories", []) + evidence["advisories"]))
        else:
            matches.append(evidence)
