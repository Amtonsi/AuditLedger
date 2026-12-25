"""Offline comparison of literal Windows registry evidence, never of live systems.

The reference is the same validated system-characteristics document used by
replay_scanoval. The independent snapshot is never passed to its two engines.
Only counts may leave this module. Reconciliation never changes raw evidence.
"""
from collections import Counter, defaultdict
from datetime import datetime
import json
import re

from auditledger.oval_altex import DEF, WIN_DEF, SC, WIN_FACTS


LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
NIL = "{http://www.w3.org/2001/XMLSchema-instance}nil"
ROOT_KEY = r"hkey_local_machine\software\microsoft\windows nt\currentversion!systemroot"


def collection_time(value):
    """Validate the agent wire format without changing its precision or rejecting old captures."""
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?"
        r"(?:Z|[+-][0-9]{2}:[0-5][0-9])", value
    ):
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def standalone(snapshot, normalize):
    if (not isinstance(snapshot, dict) or snapshot.get("format") != "auditledger-windows-offline/1"
            or snapshot.get("platform") != "windows" or snapshot.get("file_walk_only")
            or not isinstance(snapshot.get("inventory"), dict) or not collection_time(snapshot.get("captured_at"))):
        raise ValueError("Expected a standalone Windows agent inventory with a collection timestamp")
    source = snapshot["inventory"]
    fields = source.get("registry_facts")
    if not isinstance(fields, dict) or not fields:
        raise ValueError("The snapshot contains no registry observations")
    normalized = normalize(json.dumps(source, allow_nan=False, ensure_ascii=False).encode())
    if normalized.get("registry_facts") != fields:
        raise ValueError("Registry observations changed on import")
    return source


def index_views(fields):
    """A case alias is only equivalent within a view and with identical content."""
    unique = {}
    for reference, rows in fields.items():
        for row in rows:
            key = reference.translate(LOWER), row["windows_view"]
            if unique.setdefault(key, row) != row:
                unique[key] = None
    return unique


def architecture(text):
    value = str(text).strip().lower()
    if value in ("x64", "amd64", "64-bit", "64-разрядная"):
        return "x64"
    if value in ("x86", "32-bit", "32-разрядная"):
        return "x86"
    if value == "arm64":
        return "arm64"
    return None


def literal_address(obj, native):
    """No derived keys, profile hives, regex, recursion or runtime lookups."""
    parts = {}
    for field in obj:
        if field.tag == DEF + "notes":
            continue
        if field.tag in parts or len(field) or not field.tag.startswith(WIN_DEF):
            return None
        parts[field.tag] = field
    behavior = parts.pop(WIN_DEF + "behaviors", None)
    view = native
    if behavior is not None:
        if set(behavior.attrib) - {"windows_view"}:
            return None
        view = behavior.get("windows_view", native)
        if view not in ("32_bit", "64_bit"):
            return None
        if native == "32_bit":
            view = native
    if set(parts) != {WIN_DEF + k for k in ("hive", "key", "name")}:
        return None
    for tag, item in parts.items():
        allowed = {"operation", "datatype"}
        if tag == WIN_DEF + "name":
            allowed.add(NIL)
        if (item.get("operation", "equals") != "equals" or item.get("datatype", "string") != "string"
                or set(item.attrib) - allowed):
            return None
    key = (parts[WIN_DEF + "key"].text or "").replace("\\\\", "\\")
    name = parts[WIN_DEF + "name"]
    nil = name.get(NIL, "false")
    if (parts[WIN_DEF + "hive"].text != "HKEY_LOCAL_MACHINE" or not key or "!" in key
            or key.strip("\\") != key or "!" in (name.text or "") or nil not in ("false", "true", "0", "1")
            or nil in ("true", "1") and name.text):
        return None
    suffix = "" if nil in ("true", "1") else "!" + (name.text or "")
    return ("HKEY_LOCAL_MACHINE\\" + key + suffix).translate(LOWER), view


def expanded_match(raw, displayed, root):
    """Consider only the snapshot's own unambiguous SystemRoot in the same view."""
    if (not root or root.get("status") != "complete" or root.get("type") != "reg_sz"
            or not isinstance(raw, str) or not isinstance(displayed, str)):
        return False
    path = root.get("value")
    if not isinstance(path, str) or not re.fullmatch(r"[a-zA-Z]:\\[^%\r\n]+", path):
        return False
    normalized = re.sub(r"(?ai)%systemroot%", lambda _: path, raw)
    normalized = re.sub(r"(?ai)%systemdrive%", lambda _: path[:2], normalized)
    return "%" not in normalized and raw != normalized and displayed == normalized


def unmasked(node):
    return node.get("mask", "false") in ("false", "0")


def one_field(item, name, namespace=WIN_FACTS):
    nodes = item.findall(namespace + name)
    if (len(nodes) == 1 and not len(nodes[0]) and unmasked(item) and unmasked(nodes[0])
            and nodes[0].get("status", "exists") == "exists" and nodes[0].get(NIL, "false") in ("false", "0")):
        return nodes[0].text or ""
    return None


def same_address(item, address):
    """Match the complete literal identity, including a reference claiming absence."""
    target, view = address
    hive, key, name = (one_field(item, k) for k in ("hive", "key", "name"))
    if (not hive or not key or "!" in key or "!" in hive or one_field(item, "windows_view") != view):
        return False
    actual = hive + "\\" + key
    if "!" in target:
        if name is None or "!" in name:
            return False
        actual += "!" + name
    elif item.find(WIN_FACTS + "name") is not None:
        return False
    return actual.translate(LOWER) == target


def classify(address, rows, items, typed):
    if len(rows) != 1 or rows[0].get("variable_instance", "1") != "1":
        return "ambiguous_reference"
    record = rows[0]
    observed = typed.get(address)
    if address not in typed:
        return "missing_observation"
    if not observed or observed["status"] not in ("complete", "absent"):
        return "unavailable_observation"
    flag = record.get("flag")
    links = record.findall(SC + "reference")
    if not unmasked(record) or len(links) > 1 or any(not unmasked(link) for link in links):
        return "ambiguous_reference"
    refs = [items.get(link.get("item_ref")) for link in links]
    if any(item is None or item.tag != WIN_FACTS + "registry_item" or not same_address(item, address)
           or any(not unmasked(node) for node in item) for item in refs):
        return "ambiguous_reference"
    if flag == "does not exist":
        if any(item.get("status") != "does not exist"
               or any(node.get("status", "exists") != "does not exist" or node.text or len(node)
                      for field in ("type", "value") for node in item.findall(WIN_FACTS + field))
               for item in refs):
            return "ambiguous_reference"
        return "absent" if observed["status"] == "absent" else "presence_difference"
    if flag != "complete" or len(refs) != 1 or refs[0].get("status", "exists") != "exists":
        return "incomplete_reference"
    item = refs[0]
    target, view = address
    kind = one_field(item, "type")
    values = item.findall(WIN_FACTS + "value")
    if observed["status"] == "absent":
        if (target.endswith("!") and kind == "reg_none" and len(values) == 1
                and values[0].get("status") == "does not exist" and not values[0].text and not len(values[0])):
            return "absent_default_representation"
        return "presence_difference"
    if "!" not in target:
        return "ambiguous_reference" if values or item.find(WIN_FACTS + "type") is not None else "key"
    text = one_field(item, "value")
    if kind is None or text is None:
        return "incomplete_reference"
    if kind == observed.get("type") and text == observed.get("value"):
        return "typed_value"
    if (kind == "reg_sz" and observed.get("type") == "reg_expand_sz"
            and expanded_match(observed.get("value"), text, typed.get((ROOT_KEY, view)))):
        return "expanded_representation"
    return "type_or_value_difference"


def require_same_system(facts, inventory):
    """A necessary precondition for comparison, never proof of the same point in time."""
    sections = facts.findall(SC + "system_info")

    def single(name):
        return one_field(sections[0], name, SC) if len(sections) == 1 else None

    arch = architecture(inventory.get("architecture"))
    host = inventory.get("host")
    release = inventory.get("release")
    if (not arch or not isinstance(host, str) or not host.strip()
            or not isinstance(release, str) or not release.strip()
            or arch != architecture(single("architecture"))
            or (single("primary_host_name") or "").translate(LOWER) != host.translate(LOWER)
            or single("os_version") != release):
        raise ValueError("Snapshot hostname, OS version or architecture is missing or differs from the reference")
    return arch


def compare_registry(rules, facts, inventory):
    arch = require_same_system(facts, inventory)
    native = "32_bit" if arch == "x86" else "64_bit"
    typed = index_views(inventory["registry_facts"])
    recorded = defaultdict(list)
    for obj in facts.findall(f"{SC}collected_objects/{SC}object"):
        recorded[obj.get("id"), obj.get("version")].append(obj)
    items = {}
    for item in facts.find(SC + "system_data"):
        identifier = item.get("id")
        if not identifier or identifier in items:
            raise ValueError("Missing or duplicate reference item id")
        items[identifier] = item
    counts = Counter()
    excluded = 0
    seen = set()
    for obj in rules.findall(f"{DEF}objects/{WIN_DEF}registry_object"):
        key = obj.get("id"), obj.get("version")
        if not all(key) or key in seen:
            raise ValueError("Missing or duplicate registry object identity")
        seen.add(key)
        address = literal_address(obj, native)
        if address is None:
            excluded += 1
            continue
        rows = recorded.get(key)
        counts[classify(address, rows, items, typed) if rows else "missing_reference"] += 1
    exact = counts["absent"] + counts["typed_value"] + counts["key"]
    explained = counts["expanded_representation"] + counts["absent_default_representation"]
    total = sum(counts.values())
    return {"same_state_proven": False, "host_version_architecture_match": True,
            "literal_objects": total, "excluded_registry_objects": excluded,
            "exact": exact, "representation_differences": explained,
            "unresolved": total - exact - explained, "counts": dict(sorted(counts.items()))}
