"""Повторно оценивает выбранные правила Windows с использованием дополнительных фактов из инвентаризации только для чтения."""

import base64
import re
import subprocess
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from ntpath import basename, dirname, join
from pathlib import Path
from xml.etree.ElementTree import SubElement, tostring

from . import oval, oval_altex as altex, oval_evaluator
from .model import canonical, sha256
from .sources.base import CatalogError, json_document


CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
FRAMEWORK = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4"
REGISTRY = {
    CURRENT_VERSION.casefold(): {"currentbuild", "currentbuildnumber", "ubr", "installationtype", "productname",
                                 "editionid", "displayversion", "releaseid"},
    **{(FRAMEWORK + "\\" + part).casefold(): {"release", "version"} for part in ("full", "client")},
}
SYSTEM_PATH = re.compile(r"[A-Za-z]:\\Windows\\(?:System32|SysWOW64|Microsoft\.NET)\\"
                         r"(?:[A-Za-z0-9_. -]+\\)*[A-Za-z0-9_. -]+\.(?:exe|dll|sys)", re.I)
RESERVED = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", re.I)
ARCHES = {"x64": "x64", "amd64": "x64", "x86_64": "x64", "x86": "x86", "i386": "x86", "arm64": "arm64"}
BUILD = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,8}")
OBJECT_ID = re.compile(r"oval:[A-Za-z0-9._-]{1,110}:obj:[1-9][0-9]{0,17}")
PENDING = {"unknown", "error", "not evaluated"}
COLLECTION_REASONS = {"object_missing", "item_missing", "collection", "comparison"}
MAX_TARGETS = 32
MAX_SELECTED = 16
PROBED_FIELDS = {
    "file": {"filepath", "path", "filename", "version", "windows_view"},
    "registry": {"hive", "key", "name", "value", "type", "windows_view"},
}


def snapshot_identity(facts):
    info = facts.find(f"{altex.SC}system_info")
    if info is None:
        return None
    host = info.findtext(f"{altex.SC}primary_host_name", "").split(".", 1)[0].casefold()
    version = info.findtext(f"{altex.SC}os_version", "")
    architecture = ARCHES.get(info.findtext(f"{altex.SC}architecture", "").casefold())
    collected = {ref.get("item_ref") for row in facts.findall(f"{altex.SC}collected_objects/{altex.SC}object")
                 if row.get("flag") == "complete" for ref in row.findall(f"{altex.SC}reference")}
    revisions = set()
    for item in facts.findall(f"{altex.SC}system_data/{altex.WIN_FACTS}registry_item"):
        if (item.get("id") not in collected or item.get("status", "exists") != "exists" or
                item.findtext(f"{altex.WIN_FACTS}hive") != "HKEY_LOCAL_MACHINE" or
                item.findtext(f"{altex.WIN_FACTS}key", "").casefold() != CURRENT_VERSION.casefold() or
                item.findtext(f"{altex.WIN_FACTS}name", "").casefold() != "ubr" or
                item.findtext(f"{altex.WIN_FACTS}type") != "reg_dword" or
                item.findtext(f"{altex.WIN_FACTS}windows_view") != ("32_bit" if architecture == "x86" else "64_bit")):
            continue
        value = item.find(f"{altex.WIN_FACTS}value")
        if value is not None and value.get("status", "exists") == "exists" and value.get("datatype") == "int":
            if re.fullmatch(r"[0-9]{1,10}", value.text or ""):
                revisions.add(int(value.text))
    if re.fullmatch(r"[a-z0-9-]{1,63}", host) and BUILD.fullmatch(version) and architecture and len(revisions) == 1:
        return {"host": host, "version": version, "arch": architecture, "ubr": revisions.pop()}
    return None


def literal(obj, name):
    values = obj.findall(f"{altex.WIN_DEF}{name}")
    if len(values) == 1:
        value = values[0]
        if len(value) == 0 and set(value.attrib) <= {"operation", "datatype"} and (
                value.get("operation", "equals") in ("equals", "case insensitive equals") and
                value.get("datatype", "string") == "string"):
            return value.text or ""
    return ""


def request_for(obj, kind, native_view):
    fields = {child.tag for child in obj if child.tag != f"{altex.DEF}notes"}
    behavior = obj.findall(f"{altex.WIN_DEF}behaviors")
    if len(behavior) > 1 or (behavior and (len(behavior[0]) or set(behavior[0].attrib) - {"windows_view"})):
        return None
    view = behavior[0].get("windows_view", native_view) if behavior else native_view
    if view not in ("32_bit", "64_bit") or (native_view == "32_bit" and view == "64_bit"):
        return None
    fields.discard(f"{altex.WIN_DEF}behaviors")
    if kind == "file":
        if fields == {f"{altex.WIN_DEF}filepath"}:
            path = literal(obj, "filepath")
        elif fields == {f"{altex.WIN_DEF}path", f"{altex.WIN_DEF}filename"}:
            folder, name = literal(obj, "path"), literal(obj, "filename")
            path = join(folder, name) if folder and name and basename(name) == name else ""
        else:
            return None
        if view == native_view and len(path) <= 240 and SYSTEM_PATH.fullmatch(path) and not any(
                part in (".", "..") or part.endswith((".", " ")) or RESERVED.match(part) for part in path.split("\\")):
            return {"kind": "file", "path": path, "view": view}
    elif kind == "registry" and fields == {f"{altex.WIN_DEF}{field}" for field in ("hive", "key", "name")}:
        key = literal(obj, "key").replace("\\\\", "\\")
        name = literal(obj, "name")
        if literal(obj, "hive") == "HKEY_LOCAL_MACHINE" and name.casefold() in REGISTRY.get(key.casefold(), ()):
            return {"kind": "registry", "key": key, "name": name, "view": view}
    return None


def accepts_probe(engine, test, kind):
    fields = {f"{altex.WIN_DEF}{field}" for field in PROBED_FIELDS.get(kind, ())}
    fields.add(f"{altex.DEF}notes")
    for reference in test.findall(f"{altex.WIN_DEF}state"):
        state = engine.states.get(reference.get("state_ref"))
        if state is None or state.tag != f"{altex.WIN_DEF}{kind}_state" or any(
                child.tag not in fields or child.get("var_ref") for child in state):
            return False
    return True


def diagnose(engine, identifiers, native_view):
    plan, rows = {}, []
    for identifier in identifiers:
        status, _ = engine.definition(identifier)
        details, visited, test_ids = [], set(), set()
        stack = [identifier] if status in PENDING else []
        while stack:
            name = stack.pop()
            if name in visited or (definition := engine.definitions.get(name)) is None:
                continue
            if len(visited) >= oval.MAX_DEFINITIONS:
                raise CatalogError("Слишком много зависимых определений OVAL.")
            visited.add(name)
            criteria = definition.findall(f"{altex.DEF}criteria")
            if len(criteria) != 1 or any(node.get("applicability_check", "false") not in ("false", "0")
                                         for node in criteria[0].iter()):
                continue
            stack.extend(row.get("definition_ref", "") for row in definition.iter(f"{altex.DEF}extend_definition"))
            for criterion in definition.iter(f"{altex.DEF}criterion"):
                test_id = criterion.get("test_ref", "")
                if (test_id in test_ids or not oval.TEST_ID.fullmatch(test_id) or
                        criterion.get("variable_instance", "1") != "1"):
                    continue
                test_ids.add(test_id)
                outcome, reason = engine.test_cache(test_id)
                if outcome not in PENDING:
                    continue
                test = engine.tests.get(test_id)
                if test is None:
                    details.append({"test": test_id, "reason": reason, "method": "unsupported"})
                    continue
                references = test.findall(f"{altex.WIN_DEF}object")
                reference = references[0].get("object_ref", "") if len(references) == 1 else ""
                object_id = reference if OBJECT_ID.fullmatch(reference) else None
                obj = engine.objects.get(object_id)
                kind = test.tag.removeprefix(altex.WIN_DEF).removesuffix("_test")
                request = None
                if (obj is not None and reason in COLLECTION_REASONS and object_id not in engine.other_instances and
                        obj.tag == f"{altex.WIN_DEF}{kind}_object" and oval.POSITIVE.fullmatch(obj.get("version", "")) and
                        accepts_probe(engine, test, kind)):
                    request = request_for(obj, kind, native_view)
                detail = {"test": test_id, "reason": reason, "method": "unsupported"}
                if request:
                    if object_id in plan or len(plan) < MAX_TARGETS:
                        plan.setdefault(object_id, {"id": len(plan), "object": object_id, "version": obj.get("version"),
                                                    **request})
                        detail.update(method=request["kind"], target=request.get("path") or
                                      f"{request.get('key', '')}\\{request.get('name', '')}")
                    else:
                        detail["method"] = "batch_limit"
                if object_id:
                    detail["object"] = object_id
                if len(details) < 64:
                    details.append(detail)
        rows.append({"id": identifier, "result": status, "tests": details})
    return rows, list(plan.values())


def script_for(identity, plan):
    encoded = base64.b64encode(canonical({"identity": identity, "targets": plan})).decode("ascii")
    return Path(__file__).with_name("windows_oval_facts.ps1").read_text(encoding="utf-8").replace("__AUDIT_REQUEST__", encoded)


def groups_for_target(project, asset):
    from . import managed_inventory

    try:
        address = ip_address(asset)
    except ValueError:
        return []
    if any((address.is_unspecified, address.is_loopback, address.is_multicast, address.is_link_local)):
        return []
    return [group for group in managed_inventory.groups_for(project).values() if group.windows and
            group.windows.transport in ("ssh", "winrm") and
            any(address in ip_network(network) for network in group.networks)]


def reader(group, asset):
    def collect(identity, plan):
        from . import managed_collectors, managed_inventory, managed_services

        first, last = managed_inventory.validate_scope(group, asset, "windows")
        if first != last or str(first) != asset:
            raise CatalogError("Точечная оценка требует один разрешённый IP-адрес Windows.")
        try:
            found = (managed_inventory.discover_vmware(group.vmware_leases, first, last, group.windows)
                     if group.vmware_leases else managed_inventory.discover(first, last, {"windows": group.windows}))
            matching = [host for host in found["hosts"] if host["asset"] == asset and
                        host["hostname"].split(".", 1)[0].casefold() == identity["host"] and
                        group.windows.covers(host["hostname"])]
            if len(matching) != 1:
                raise CatalogError("Узел не прошёл проверку имени и области доступа группы.")
            candidate = matching[0]
            if group.directory and candidate["hostname"] not in set(managed_services.read("directory", group.directory)):
                raise CatalogError("Узел не найден в настроенной области каталога AD.")
            script = script_for(identity, plan)
            if group.windows.transport == "winrm":
                networks = tuple(map(ip_network, group.networks))
                if any(not any(ip_address(address) in network for network in networks) for address in candidate["addresses"]):
                    raise CatalogError("Обнаружен адрес узла за пределами разрешённых сетей.")
                status, data = managed_collectors.read_winrm(group.windows, candidate, script=script)
            else:
                status, data = managed_collectors.read_ssh(group.windows, candidate, "windows", script=script)
        except subprocess.TimeoutExpired as exc:
            raise CatalogError("Превышено время точечного сбора Windows.") from exc
        if status != "collected" or data is None:
            raise CatalogError("Точечный сбор Windows недоступен. Проверьте транспорт и сроки действия учётной записи.")
        return json_document(data)

    return collect


def merge_facts(facts, plan, payload):
    collected = facts.find(f"{altex.SC}collected_objects")
    if collected is None:
        collected = SubElement(facts, f"{altex.SC}collected_objects")
    system = facts.find(f"{altex.SC}system_data")
    if system is None:
        system = SubElement(facts, f"{altex.SC}system_data")
    existing_items = {row.get("id") for row in system}
    counter = 1
    original = {(row.get("id"), row.get("variable_instance", "1")): row for row in collected}
    received = {}
    if not isinstance(payload, list) or len(payload) > len(plan):
        raise CatalogError("Неверный ответ точечного сборщика Windows.")
    for row in payload:
        if (not isinstance(row, dict) or type(row.get("id")) is not int or row["id"] in received or
                not 0 <= row["id"] < len(plan) or row.get("status") not in ("complete", "absent", "unavailable")):
            raise CatalogError("Неверный объект в ответе точечного сборщика Windows.")
        received[row["id"]] = row
    evidence = []
    for request in plan:
        observation = received.get(request["id"], {"status": "unavailable"})
        outcome = observation["status"]
        values = {"windows_view": request["view"]}
        if outcome == "complete":
            value = observation.get("value")
            if request["kind"] == "file":
                if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){3}", value):
                    outcome = "unavailable"
                else:
                    values.update(filepath=request["path"], path=dirname(request["path"]),
                                  filename=basename(request["path"]), version=value)
            else:
                registry_type = observation.get("type")
                if (not isinstance(value, str) or not (0 < len(value) <= 300) or not value.isprintable() or
                        registry_type not in ("reg_sz", "reg_dword") or
                        (registry_type == "reg_dword" and not re.fullmatch(r"[0-9]{1,10}", value))):
                    outcome = "unavailable"
                else:
                    values.update(hive="HKEY_LOCAL_MACHINE", key=request["key"], name=request["name"],
                                  type=registry_type, value=value)
        entry = {"object": request["object"], "status": outcome}
        evidence.append(entry)
        if outcome == "unavailable":
            continue
        prior = original.get((request["object"], "1"))
        if prior is not None:
            collected.remove(prior)
        record = SubElement(collected, f"{altex.SC}object", id=request["object"], version=request["version"],
                            flag="complete" if outcome == "complete" else "does not exist")
        if outcome == "complete":
            while str(counter) in existing_items:
                counter += 1
            item_id = str(counter)
            counter += 1
            SubElement(record, f"{altex.SC}reference", item_ref=item_id)
            item = SubElement(system, f"{altex.WIN_FACTS}{request['kind']}_item", id=item_id, status="exists")
            for field, content in values.items():
                datatype = {"datatype": "version"} if field == "version" else (
                    {"datatype": "int"} if field == "value" and values.get("type") == "reg_dword" else {})
                SubElement(item, f"{altex.WIN_FACTS}{field}", **datatype).text = content
            entry["value"] = observation["value"]
    return evidence


def evaluate_targeted(facts_xml, rules_xml, identifiers, collect):
    ids = tuple(dict.fromkeys(identifiers))
    if not 0 < len(ids) <= MAX_SELECTED or any(not oval.DEFINITION_ID.fullmatch(identifier) for identifier in ids):
        raise CatalogError("Выберите определения OVAL для точечной проверки.")
    with oval_evaluator.HEAVY_EVALUATION:
        facts = oval_evaluator.characteristics_document(facts_xml)
        definitions = oval_evaluator.definitions_document(rules_xml)
        engine = altex.Evaluation(definitions, facts)
        if any(identifier not in engine.definitions for identifier in ids):
            raise CatalogError("Выбранное определение отсутствует в закреплённой редакции OVAL.")
        identity = snapshot_identity(facts)
        native_view = "32_bit" if identity and identity["arch"] == "x86" else "64_bit"
        before, plan = diagnose(engine, ids, native_view)
        evidence, collected_at = [], None
        if plan:
            if identity is None:
                raise CatalogError("В исходном снимке отсутствуют сборка, ревизия или идентификатор Windows.")
            observed = collect(identity, plan)
            if not isinstance(observed, dict) or observed.get("identity") != identity:
                raise CatalogError("Имя, архитектура, сборка или ревизия Windows изменились. Выполните новый аудит.")
            collected_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            evidence = merge_facts(facts, plan, observed.get("facts"))
        result, provenance = oval_evaluator.recorded_results(facts, definitions, "AuditLedger Windows OVAL", identifiers=ids)
        report = oval.parse(result, definitions)
        report.update(oval.system_metadata(facts.find(f"{altex.SC}system_info")))
        for item in (*report["results"], *report["policy_results"]):
            item["tests"] = provenance[item["id"]]
        report["evaluation"] = {
            "mode": "windows-targeted", "facts_sha256": sha256(facts_xml), "definitions_sha256": sha256(rules_xml),
            "facts_at": oval.label(facts.findtext("s:generator/c:timestamp", namespaces=oval.NS), 64),
            "targeted": {"before": before, "requested": len(plan), "evidence": evidence, "collected_at": collected_at,
                         "evidence_sha256": sha256(canonical(evidence)),
                         "collected": sum(row["status"] in ("complete", "absent") for row in evidence)},
        }
        return result, report
