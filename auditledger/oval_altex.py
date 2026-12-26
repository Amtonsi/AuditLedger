"""Выполняет поддерживаемые тесты ALTEX и Windows OVAL по записанным характеристикам."""

import re
from functools import lru_cache
from itertools import product
from math import prod
from weakref import proxy
from xml.etree.ElementTree import Element, SubElement

import regex

from . import oval
from .sources.base import CatalogError


DEF = f"{{{oval.NS['d']}}}"
SC = f"{{{oval.NS['s']}}}"
ALT_DEF = f"{{{oval.NS['d']}#altx}}"
ALT_FACTS = (f"{{{oval.NS['s']}#alxt}}", f"{{{oval.NS['s']}#altx}}")
WIN_DEF = f"{{{oval.NS['d']}#windows}}"
WIN_FACTS = f"{{{oval.NS['s']}#windows}}"
IND_DEF = f"{{{oval.NS['d']}#independent}}"
IND_FACTS = f"{{{oval.NS['s']}#independent}}"
SUPPORTED = {
    "phpfile": {"filepath", "path", "filename", "pattern", "instance", "text", "subexpression", "windows_view"},
    "apachefile": {"filepath", "path", "filename", "xpath", "value_of", "windows_view"},
    "nginxfile": {"filepath", "path", "filename", "xpath", "value_of", "windows_view"},
    "section": {"section_command", "section_config_lines", "config_line"},
    "terminallinesection": {"section_command", "section_config_lines", "config_line", "access_class_in"},
    "hostinfo": {"host_name", "domain_name"},
}
PROCESS_FIELDS = {"command_line", "pid", "ppid", "priority", "image_path", "current_dir"}
WINDOWS = {
    "registry": {"hive", "key", "name", "last_write_time", "type", "value", "windows_view"},
    "file": {"filepath", "path", "filename", "owner", "size", "a_time", "c_time", "m_time",
             "ms_checksum", "version", "type", "development_class", "company", "internal_name",
             "language", "original_filename", "product_name", "product_version", "windows_view"},
    "process": PROCESS_FIELDS,
    "process58": PROCESS_FIELDS | {"creation_time", "dep_enabled", "primary_window_text", "name"},
    "lockoutpolicy": {"force_logoff", "lockout_duration", "lockout_observation_window", "lockout_threshold"},
    "passwordpolicy": {"max_passwd_age", "min_passwd_age", "min_passwd_len", "password_hist_len",
                       "password_complexity", "reversible_encryption"},
    "service": {"service_name", "display_name", "description", "service_type", "start_type", "current_state",
                "controls_accepted", "start_name", "path", "pid", "service_flag", "dependencies"},
    "cmdlet": {"module_name", "module_id", "module_version", "verb", "noun", "parameters", "select", "value"},
    "volume": {
        "rootpath", "file_system", "name", "drive_type", "volume_max_component_length", "serial_number",
        "file_case_sensitive_search", "file_case_preserved_names", "file_unicode_on_disk", "file_persistent_acls",
        "file_file_compression", "file_volume_quotas", "file_supports_sparse_files", "file_supports_reparse_points",
        "file_supports_remote_storage", "file_volume_is_compressed", "file_supports_object_ids",
        "file_supports_encryption", "file_named_streams", "file_read_only_volume", "file_sequential_write_once",
        "file_supports_transactions", "file_supports_hard_links", "file_supports_extended_attributes",
        "file_supports_open_by_file_id", "file_supports_usn_journal",
    },
    "wmi": {"namespace", "wql", "result"},
    "wmi57": {"namespace", "wql", "result"},
}
INDEPENDENT = {
    "family": {"family"},
    "filehash": {"filepath", "path", "filename", "md5", "sha1", "windows_view"},
    "filehash58": {"filepath", "path", "filename", "hash_type", "hash", "windows_view"},
    "environmentvariable": {"name", "value"},
    "environmentvariable58": {"pid", "name", "value"},
    "textfilecontent54": {"filepath", "path", "filename", "pattern", "instance", "text", "subexpression"},
    "xmlfilecontent": set(),
    "variable": {"var_ref", "value"},
}
FIELD_DATATYPE = {
    field: datatype
    for datatype, fields in {
        "int": {
            "instance", "size", "a_time", "c_time", "m_time", "last_write_time", "pid", "ppid", "creation_time",
            "force_logoff", "lockout_duration", "lockout_observation_window", "lockout_threshold", "max_passwd_age",
            "min_passwd_age", "min_passwd_len", "password_hist_len", "volume_max_component_length", "serial_number",
        },
        "boolean": {"dep_enabled", "password_complexity", "reversible_encryption", "service_flag"}
                   | {field for field in WINDOWS["volume"] if field.startswith("file_") and field != "file_system"},
        "version": {"version", "product_version", "module_version"},
    }.items()
    for field in fields
}
SKIP = "not evaluated"
TRUE = "true"
FALSE = "false"
BOOL = {"true": True, "1": True, "false": False, "0": False}
INT = re.compile(r"[+-]?[0-9]{1,128}")
VERSION = re.compile(r"[0-9]{1,128}(?:[^\d][0-9]{1,128}){0,31}")
NIL = "{http://www.w3.org/2001/XMLSchema-instance}nil"
RELATIONS = {
    "greater than": lambda a, b: a > b,
    "greater than or equal": lambda a, b: a >= b,
    "less than": lambda a, b: a < b,
    "less than or equal": lambda a, b: a <= b,
}


def configured(definitions):
    return any(element.tag.startswith(ALT_DEF) for element in definitions.iter())


def has_windows_tests(definitions):
    tests = definitions.find(f"{DEF}tests")
    return tests is not None and any(test.tag.startswith(WIN_DEF) for test in tests)


def remove_custom_items(facts):
    data = facts.find(f"{SC}system_data")
    if data is None:
        return False
    custom = [item for item in data if item.tag.startswith(ALT_FACTS)]
    if not custom:
        return False
    removed = {item.get("id") for item in custom}
    for item in custom:
        data.remove(item)
    objects = facts.find(f"{SC}collected_objects")
    if objects is not None:
        for item in list(objects):
            if any(ref.get("item_ref") in removed for ref in item.findall(f"{SC}reference")):
                objects.remove(item)
    return True


def join_outcomes(values, operator):
    if operator not in ("AND", "OR", "ONE", "XOR"):
        return SKIP
    if not values:
        return SKIP
    applicable = [value for value in values if value != "not applicable"]
    if not applicable:
        return "not applicable"
    if operator == "AND" and FALSE in applicable:
        return FALSE
    if operator == "OR" and TRUE in applicable:
        return TRUE
    truth_count = applicable.count(TRUE)
    if operator == "ONE" and truth_count > 1:
        return FALSE
    for result in ("error", "unknown", SKIP):
        if result in applicable:
            return result
    return TRUE if (operator == "AND" or operator == "ONE" and truth_count == 1
                    or operator == "XOR" and truth_count % 2) else FALSE


def aggregate(values, check):
    if check == "all":
        return join_outcomes(values, "AND")
    if check == "at least one":
        return join_outcomes(values, "OR")
    if check == "only one":
        return join_outcomes(values, "ONE")
    if check == "none satisfy":
        return negate(join_outcomes(values, "OR"), "true")
    return SKIP


def negate(result, flag):
    if flag not in BOOL:
        return SKIP
    return {TRUE: FALSE, FALSE: TRUE}.get(result, result) if BOOL[flag] else result


def masked(entity):
    # Only collected entities and fields carry a hidden observation. Never
    # interpret a mask on an OVAL definition as a change to the rule.
    return entity.get("mask", "false").strip() not in ("false", "0")


def compare_record(wanted, actual, *, recorded_string=False, allow_pattern=False, resolve_variable=None):
    if not len(wanted) or wanted.get("operation", "equals") != "equals":
        return SKIP
    expected = {}
    for field in wanted:
        name = field.get("name")
        if field.tag != f"{DEF}field" or not name or name in expected or field.get("datatype") == "record":
            return SKIP
        expected[name] = field
    values = {}
    for field in actual:
        name = field.get("name")
        if field.tag != f"{SC}field" or not name or field.get("datatype") == "record":
            return "unknown"
        values.setdefault(name, []).append(field)
    results = []
    for name, field in expected.items():
        if name not in values:
            results.append("error")
        else:
            choices = [field]
            if reference := field.get("var_ref"):
                literals = resolve_variable(reference) if resolve_variable else ()
                if not literals or field.get("datatype", "string") != "string" or len(field):
                    results.append(SKIP)
                    continue
                attrs = {key: val for key, val in field.attrib.items() if key not in ("var_ref", "var_check")}
                choices = [Element(field.tag, attrs) for _ in literals]
                for choice, literal in zip(choices, literals):
                    choice.text = literal
            outcomes = []
            for value in values[name]:
                checks = []
                for choice in choices:
                    implicit_pattern = field.get("datatype") is None and choice.get("operation") == "pattern match"
                    default_type = ("string" if implicit_pattern else
                                    (value.get("datatype") or "string") if field.get("datatype") is None else "string")
                    checks.append(compare(choice, value, default_type, recorded_string=recorded_string,
                                          registry_integer=implicit_pattern, allow_pattern=allow_pattern))
                outcomes.append(aggregate(checks, field.get("var_check", "all") if reference else "all"))
            results.append(aggregate(outcomes, field.get("entity_check", "all")))
    return join_outcomes(results, "AND")


def compare(wanted, actual, default_type, *, recorded_string=False, registry_integer=False, allow_pattern=False,
            resolve_variable=None):
    if wanted.get("var_ref") or wanted.get(NIL) in ("true", "1"):
        return SKIP
    status = actual.get("status", "exists")
    if status == "error":
        return "error"
    # A record mask applies to every field even when a child says mask="false".
    if status != "exists" or masked(actual) or actual.get(NIL) in ("true", "1"):
        return "unknown"
    dtype = wanted.get("datatype", default_type)
    if default_type != "string" and dtype != default_type:
        return SKIP
    actual_type = actual.get("datatype", default_type)
    convert_to_text = registry_integer and actual_type == "int" and dtype == "string"
    if actual_type != dtype and not (convert_to_text or
                                    (recorded_string and actual_type == "string" and dtype in ("version", "int"))):
        return "unknown"
    if dtype == default_type == "record":
        return compare_record(wanted, actual, recorded_string=recorded_string, allow_pattern=allow_pattern,
                              resolve_variable=resolve_variable)
    if len(wanted) or len(actual):
        return SKIP
    op = wanted.get("operation", "equals")
    expected, observed = wanted.text or "", actual.text or ""
    if convert_to_text:
        if not INT.fullmatch(observed.strip()):
            return "unknown"
        observed = str(int(observed))
    if op == "pattern match" and dtype == "string" and allow_pattern:
        if len(expected) > 2048 or len(observed) > 4096:
            return SKIP
        try:
            matched = regex.search(expected, observed, flags=regex.VERSION0, timeout=0.02)
        except (regex.error, TimeoutError):
            return SKIP
        return TRUE if matched is not None else FALSE
    if dtype == "int":
        if not (INT.fullmatch(expected.strip()) and INT.fullmatch(observed.strip())):
            return "unknown"
        expected, observed = int(expected), int(observed)
    elif dtype == "boolean":
        if expected.strip() not in BOOL or observed.strip() not in BOOL:
            return "unknown"
        expected, observed = BOOL[expected.strip()], BOOL[observed.strip()]
    elif dtype == "version":
        expected, observed = expected.strip(), observed.strip()
        if not VERSION.fullmatch(expected) or not VERSION.fullmatch(observed):
            return "unknown"
        expected = [int(part) for part in re.split(r"[^\d]", expected)]
        observed = [int(part) for part in re.split(r"[^\d]", observed)]
        expected.extend([0] * (len(observed) - len(expected)))
        observed.extend([0] * (len(expected) - len(observed)))
    elif dtype != "string":
        return SKIP
    if op in ("case insensitive equals", "case insensitive not equal") and dtype == "string":
        equal = observed.casefold() == expected.casefold()
        return TRUE if equal == (op == "case insensitive equals") else FALSE
    if op in ("equals", "not equal"):
        return TRUE if (observed == expected) == (op == "equals") else FALSE
    if op in RELATIONS and dtype in ("int", "version"):
        return TRUE if RELATIONS[op](observed, expected) else FALSE
    return SKIP


def defender_platform_version(wanted, item, record):
    # Некоторые правила называют выбранную версию платформы Defender «version».
    if not any(field.tag == f"{DEF}field" and field.get("name") == "version" and
               field.get("datatype") == "version" for field in wanted):
        return record
    if masked(record) or len(record) != 1:
        return record
    observed = record[0]
    if observed.tag != f"{SC}field" or observed.get("name") != "amproductversion" or len(observed):
        return record
    selected = item.findall(f"{WIN_FACTS}select/{SC}field")
    context = [item.find(f"{WIN_FACTS}{name}") for name in ("verb", "noun", "select")]
    hidden = any(node is not None and masked(node) for node in context + selected)
    if not hidden and (
            item.findtext(f"{WIN_FACTS}verb", "").casefold() != "get"
            or item.findtext(f"{WIN_FACTS}noun", "").casefold() != "mpcomputerstatus"
            or [(field.get("name"), (field.text or "").casefold(), field.get("status", "exists"))
                for field in selected] != [("property", "amproductversion", "exists")]):
        return record
    normalized = Element(record.tag, record.attrib)
    normalized.append(observed)
    alias = Element(observed.tag, {**observed.attrib, "name": "version"})
    if hidden or masked(observed):
        alias.set("mask", "true")
    else:
        alias.text = observed.text
    normalized.append(alias)
    return normalized


def compare_state(kind, state, item, definition_ns, facts_ns, fields, resolve_variable=None, filtering=False):
    dimensions = []
    for wanted in state:
        if not wanted.tag.startswith(definition_ns):
            if wanted.tag == f"{DEF}notes":
                continue
            return SKIP
        field = wanted.tag.removeprefix(definition_ns)
        if field not in fields:
            return SKIP
        actual = item.findall(f"{facts_ns}{field}")
        cmdlet = kind == "cmdlet"
        is_record = (kind == "wmi57" and field == "result") or (cmdlet and field in {"parameters", "select", "value"})
        datatype = "record" if is_record else FIELD_DATATYPE.get(field, "string")
        if cmdlet and field == "value":
            actual = [defender_platform_version(wanted, item, record) for record in actual]
        if not actual:
            dimensions.append("unknown")
        else:
            registry_value = kind == "registry" and field == "value"
            registry_type = item.find(f"{facts_ns}type") if registry_value else None
            registry_integer = (registry_type is not None and not masked(registry_type)
                                and registry_type.text in ("reg_dword", "reg_qword"))
            text_capture = kind == "textfilecontent54" and field == "subexpression"
            variable_value = kind == "variable" and field == "value"
            choices = [wanted]
            reference = wanted.get("var_ref") if filtering else None
            if reference:
                literals = resolve_variable(reference) if resolve_variable else ()
                if not literals or wanted.get("datatype", "string") != "string" or len(wanted):
                    return SKIP
                attrs = {key: value for key, value in wanted.attrib.items() if key not in ("var_ref", "var_check")}
                choices = [Element(wanted.tag, attrs) for _ in literals]
                for choice, literal in zip(choices, literals):
                    choice.text = literal
            dimensions.append(aggregate([
                aggregate([compare(choice, part, datatype,
                                   recorded_string=registry_value or text_capture or variable_value or cmdlet,
                                   registry_integer=registry_integer,
                                   allow_pattern=filtering or cmdlet or variable_value or
                                   kind in ("registry", "textfilecontent54", "wmi57"),
                                   resolve_variable=resolve_variable if kind == "wmi57" else None)
                           for choice in choices], wanted.get("var_check", "all") if reference else "all")
                for part in actual], wanted.get("entity_check", "all")))
    return join_outcomes(dimensions, state.get("operator", "AND"))


def indexed(root, container, section, key="id", instance=False):
    group = root.find(container)
    if group is None:
        return {}
    values = {}
    for row in group:
        if not row.get(key):
            raise CatalogError(f"В разделе {section} отсутствует идентификатор OVAL.")
        identifier = (row.get(key), row.get("variable_instance", "1")) if instance else row.get(key)
        if identifier in values:
            raise CatalogError(f"В разделе {section} повторяется идентификатор OVAL.")
        values[identifier] = row
    return values


def existence_result(check, existing, absent, errors, uncollected):
    """OVAL ExistenceEnumeration for item references with a complete collection flag."""
    if ((check == "all_exist" and absent) or (check == "none_exist" and existing)
            or (check == "only_one_exists" and existing > 1)):
        return FALSE
    if (check in ("at_least_one_exists", "any_exist") and existing) or (check == "any_exist" and not errors):
        return TRUE
    if errors:
        return "error"
    if uncollected:
        return "unknown"
    return TRUE if check == "none_exist" or existing else FALSE


def bounded_evidence(groups, result):
    """Preserve the decisive child when a large tree exceeds the report budget."""
    if sum(len(group) for _, group in groups) > 32:
        groups.sort(key=lambda group: group[0] != result)
    evidence = []
    for _, group in groups:
        evidence.extend(group[:32 - len(evidence)])
        if len(evidence) == 32:
            break
    return evidence


COLLECTION_FLAGS = frozenset(("error", "complete", "incomplete", "does not exist", "not collected", "not applicable"))


def union_flag(left, right):
    """OVAL SetOperatorEnumeration, UNION. Only not applicable is neutral."""
    if left not in COLLECTION_FLAGS or right not in COLLECTION_FLAGS:
        return None
    if "error" in (left, right):
        return "error"
    if left == right or right == "not applicable":
        return left
    if left == "not applicable":
        return right
    if left in ("incomplete", "not collected") or right in ("incomplete", "not collected"):
        return "incomplete"
    return "complete"


class Evaluation:
    def __init__(self, definitions, facts):
        self.definitions = indexed(definitions, f"{DEF}definitions", "definitions")
        self.tests = indexed(definitions, f"{DEF}tests", "tests")
        self.objects = indexed(definitions, f"{DEF}objects", "objects")
        self.states = indexed(definitions, f"{DEF}states", "states")
        self.variables = indexed(definitions, f"{DEF}variables", "variables")
        self.collected = indexed(facts, f"{SC}collected_objects", "collected_objects", instance=True)
        self.other_instances = {identifier for identifier, instance in self.collected if instance != "1"}
        self.items = indexed(facts, f"{SC}system_data", "system_data")
        # Кэши хранятся в средстве оценки. Слабая ссылка на него позволяет освободить его XML после завершения запуска.
        evaluator = proxy(self)
        self.test_cache = lru_cache(maxsize=max(1, min(len(self.tests), 100_000)))(
            lambda identifier: evaluator.test(identifier))
        self.state_variable = lru_cache(maxsize=512)(lambda identifier: evaluator.string_variable(identifier))
        self.results = {}
        self.item_counts = {}

    def string_variable(self, identifier, path=(), budget=None):
        if budget is None:
            budget = [256]
        if identifier in path or len(path) >= 16 or budget[0] <= 0:
            return ()
        budget[0] -= 1
        variable = self.variables.get(identifier)
        if variable is None or variable.get("datatype") != "string":
            return ()
        nodes = [node for node in variable if node.tag != f"{DEF}notes"]
        if variable.tag == f"{DEF}constant_variable" and all(node.tag == f"{DEF}value" and not len(node) for node in nodes):
            values = tuple(node.text or "" for node in nodes)
            return values if len(values) <= 128 and all(len(value) <= 2048 for value in values) else ()
        if variable.tag != f"{DEF}local_variable" or len(nodes) != 1 or nodes[0].tag != f"{DEF}concat" or len(nodes[0]) > 16:
            return ()
        parts = []
        for node in nodes[0]:
            if (node.tag == f"{DEF}literal_component" and set(node.attrib) <= {"datatype"} and not len(node)
                    and node.get("datatype", "string") == "string"):
                parts.append((node.text or "",))
            elif node.tag == f"{DEF}variable_component" and set(node.attrib) == {"var_ref"} and not len(node):
                parts.append(self.string_variable(node.get("var_ref"), (*path, identifier), budget))
            else:
                return ()
        if not parts or prod(map(len, parts)) > 128 or sum(max(map(len, part), default=0) for part in parts) > 2048:
            return ()
        return tuple("".join(values) for values in product(*parts))

    def recorded_object(self, object_ref, obj, kind, definition_ns, facts_namespaces, fields, path=(), depth=0):
        records = [record for (identifier, _), record in self.collected.items() if identifier == object_ref]
        nodes = [node for node in obj if node.tag != f"{DEF}notes"]
        if len(nodes) != 1 or nodes[0].tag != f"{DEF}set":
            if depth > 0 and records:
                return self.merge_recorded_instances(object_ref, obj.get("version", ""), records)
            record = self.collected.get((object_ref, "1"))
            if record is None or not obj.get("version") or obj.get("version") != record.get("version"):
                return None, ("unknown", "object_missing")
            return record, None
        if records:
            # Каждый записанный instance содержит свою вычисленную выборку; UNION объединяет их без повторной фильтрации.
            return self.merge_recorded_instances(object_ref, obj.get("version", ""), records)
        if object_ref in path or depth >= 16:
            return None, (SKIP, "unsupported")
        # Отсутствующий итоговый объект восстанавливается только из записанных дочерних выборов.
        return self.resolve_set(nodes[0], object_ref, obj.get("version", ""), kind, definition_ns,
                                facts_namespaces, fields, (*path, object_ref), depth)

    def merge_recorded_instances(self, object_ref, version, records):
        references, bindings = [], []
        combined = "not applicable"
        for record in records:
            if not version or record.get("version") != version:
                return None, ("unknown", "object_missing")
            flag = record.get("flag")
            if flag == "error":
                return None, ("error", "collection")
            combined = union_flag(combined, flag)
            if combined is None:
                return None, ("unknown", "collection")
            if flag in ("not applicable", "not collected"):
                continue
            selected = [row.get("item_ref") for row in record.findall(f"{SC}reference")]
            if flag == "complete" and not selected:
                return None, ("unknown", "item_missing")
            references.extend(selected)
            bindings.extend((row.get("variable_id"), row.text or "")
                            for row in record.findall(f"{SC}variable_value"))
        if any(not reference for reference in references):
            return None, ("unknown", "item_missing")
        if any(not identifier for identifier, _ in bindings):
            return None, (SKIP, "unsupported")
        references = list(dict.fromkeys(references))
        bindings = list(dict.fromkeys(bindings))
        if len(references) > 4096 or len(bindings) > 4096:
            return None, (SKIP, "unsupported")
        record = Element(f"{SC}object", {"id": object_ref, "version": version,
                                        "flag": combined})
        for identifier, value in bindings:
            binding = SubElement(record, f"{SC}variable_value", variable_id=identifier)
            binding.text = value
        for reference in references:
            SubElement(record, f"{SC}reference", item_ref=reference)
        return record, None

    def resolve_set(self, node, object_ref, version, kind, definition_ns, facts_namespaces, fields, path, depth):
        if node.get("set_operator", "UNION") != "UNION" or depth >= 16:
            return None, (SKIP, "unsupported")
        references, bindings, filters = [], [], []
        combined = "not applicable"
        branches = 0
        for child in node:
            if child.tag == f"{DEF}object_reference":
                branches += 1
                reference = (child.text or "").strip()
                referenced = self.objects.get(reference)
                if len(child) or child.attrib or not reference:
                    return None, (SKIP, "unsupported")
                if (reference in path or referenced is None or
                        referenced.tag != f"{definition_ns}{kind}_object"):
                    return None, (("unknown", "object_missing") if referenced is None or
                                  referenced.tag != f"{definition_ns}{kind}_object" else (SKIP, "unsupported"))
                selection, error = self.recorded_object(reference, referenced, kind, definition_ns,
                                                        facts_namespaces, fields, path, depth + 1)
                if error:
                    return None, error
            elif child.tag == f"{DEF}set":
                branches += 1
                selection, error = self.resolve_set(child, object_ref, version, kind, definition_ns,
                                                    facts_namespaces, fields, path, depth + 1)
                if error:
                    return None, error
            elif child.tag == f"{DEF}filter":
                action = child.get("action", "exclude")
                state_ref = (child.text or "").strip()
                if len(child) or set(child.attrib) - {"action"} or action not in ("include", "exclude") or not state_ref:
                    return None, (SKIP, "unsupported")
                filters.append((action, state_ref))
                continue
            else:
                return None, (SKIP, "unsupported")
            flag = selection.get("flag")
            if flag == "error":
                return None, ("error", "collection")
            combined = union_flag(combined, flag)
            if combined is None:
                return None, ("unknown", "collection")
            if flag in ("not applicable", "not collected"):
                continue
            selected_references = [row.get("item_ref") for row in selection.findall(f"{SC}reference")]
            if flag == "complete" and not selected_references:
                return None, ("unknown", "item_missing")
            references.extend(selected_references)
            bindings.extend((row.get("variable_id"), row.text or "")
                            for row in selection.findall(f"{SC}variable_value"))
        if not branches:
            return None, (SKIP, "unsupported")
        if any(not reference for reference in references):
            return None, ("unknown", "item_missing")
        if any(not identifier for identifier, _ in bindings):
            return None, (SKIP, "unsupported")
        references = list(dict.fromkeys(references))
        bindings = list(dict.fromkeys(bindings))
        if len(references) > 4096 or len(bindings) > 4096:
            return None, (SKIP, "unsupported")
        item_kind = {"process58": "process", "textfilecontent54": "textfilecontent"}.get(kind, kind)
        item_namespaces = {f"{ns}{item_kind}_item": ns for ns in facts_namespaces}
        rows = {reference: self.items.get(reference) for reference in references}
        if filters:
            kept = []
            for reference in references:
                row = rows[reference]
                if row is None or row.tag not in item_namespaces:
                    return None, ("unknown", "item_missing")
                status = row.get("status", "exists")
                if status not in ("exists", "does not exist"):
                    return None, ("error" if status == "error" else "unknown", "collection")
                if status == "does not exist":
                    kept.append(reference)
                    continue
                votes = []
                for action, state_ref in filters:
                    state = self.states.get(state_ref)
                    if state is None or state.tag != f"{definition_ns}{kind}_state":
                        return None, ("unknown", "state_missing")
                    outcome = compare_state(kind, state, row, definition_ns, item_namespaces[row.tag], fields,
                                            self.state_variable, filtering=True)
                    if outcome == TRUE:
                        votes.append(action == "include")
                    elif outcome == FALSE:
                        votes.append(action == "exclude")
                    elif outcome == SKIP:
                        return None, (SKIP, "unsupported")
                    elif outcome == "error":
                        return None, ("error", "collection")
                    else:
                        votes.append(None)
                if False in votes:
                    continue
                if None in votes:
                    return None, ("unknown", "collection")
                kept.append(reference)
            references = kept
            if combined == "complete" and not any(rows[ref].get("status", "exists") == "exists"
                                                   for ref in references):
                combined = "does not exist"
        record = Element(f"{SC}object", {"id": object_ref, "version": version,
                                        "flag": combined})
        for identifier, value in bindings:
            binding = SubElement(record, f"{SC}variable_value", variable_id=identifier)
            binding.text = value
        for reference in references:
            SubElement(record, f"{SC}reference", item_ref=reference)
        return record, None

    def test(self, identifier):
        test = self.tests.get(identifier)
        if test is None:
            return "unknown", "test_missing"
        namespace, _, localname = test.tag.rpartition("}")
        definition_ns = namespace + "}"
        kind = localname.removesuffix("_test")
        if localname != f"{kind}_test":
            return SKIP, "unsupported"
        if definition_ns == ALT_DEF:
            if kind == "shellcmd":
                return SKIP, "command"
            fields, facts_namespaces = SUPPORTED.get(kind), ALT_FACTS
        elif definition_ns == WIN_DEF:
            fields, facts_namespaces = WINDOWS.get(kind), (WIN_FACTS,)
        elif definition_ns == IND_DEF and kind in INDEPENDENT:
            fields, facts_namespaces = INDEPENDENT[kind], (IND_FACTS,)
        else:
            return SKIP, "standard_oval"
        if fields is None:
            return SKIP, "unsupported"
        check = test.get("check")
        objects = test.findall(f"{definition_ns}object")
        if len(objects) != 1 or check not in ("all", "at least one", "only one", "none satisfy"):
            return SKIP, "unsupported"
        object_ref = objects[0].get("object_ref", "")
        obj = self.objects.get(object_ref)
        if obj is None or obj.tag != f"{definition_ns}{kind}_object":
            return "unknown", "object_missing"
        record, error = self.recorded_object(object_ref, obj, kind, definition_ns, facts_namespaces, fields)
        if error:
            return error
        flag = record.get("flag")
        if flag == "error":
            return "error", "collection"
        variables = {row.get("var_ref") for row in obj.iter() if row.get("var_ref")}
        bindings = record.findall(f"{SC}variable_value")
        has_set = any(row.tag in (f"{DEF}set", f"{DEF}filter") for row in obj.iter())
        if variables or bindings or has_set:
            # Ревизия соответствующего объекта уже содержит вычисленный сборщиком выбор.
            # Повторно использовать её, только если экземпляр 1 единственный и записаны прямые привязки.
            can_reuse_selection = ((definition_ns == WIN_DEF and (kind in ("file", "registry") or
                                     kind == "service" and not variables and not bindings))
                                   or (definition_ns == IND_DEF and kind in ("textfilecontent54", "variable")))
            if (not can_reuse_selection or not has_set and object_ref in self.other_instances
                    or not variables.issubset({value.get("variable_id") for value in bindings})):
                return SKIP, "unsupported"
        expected = test.get("check_existence", "at_least_one_exists")
        if expected not in ("at_least_one_exists", "none_exist", "all_exist", "any_exist", "only_one_exists"):
            return SKIP, "unsupported"
        if flag == "not applicable":
            return "not applicable", "collection"
        item_kind = {"process58": "process", "textfilecontent54": "textfilecontent"}.get(kind, kind)
        item_namespaces = {f"{ns}{item_kind}_item": ns for ns in facts_namespaces}
        identifiers = [row.get("item_ref") for row in record.findall(f"{SC}reference")]
        rows = [self.items.get(identifier) for identifier in identifiers]
        if flag == "does not exist":
            # Сборщик может сохранять явные отрицательные элементы для каждого кандидата.
            if any(row is None or row.tag not in item_namespaces or row.get("status") != "does not exist"
                   for row in rows):
                return "unknown", "collection"
            return (TRUE if expected in ("none_exist", "any_exist") else FALSE), "collection"
        incomplete = flag == "incomplete"
        if flag != "complete" and not incomplete or incomplete and not rows:
            return "unknown", "collection"
        if (not rows or len(set(identifiers)) != len(identifiers)
                or any(row is None or row.tag not in item_namespaces for row in rows)):
            return "unknown", "item_missing"
        existence = [row.get("status", "exists") for row in rows]
        if any(status not in ("exists", "does not exist", "error", "not collected") for status in existence):
            return "unknown", "collection"
        present = [row for row, status in zip(rows, existence) if status == "exists"]
        if kind == "variable":
            references = obj.findall(f"{IND_DEF}var_ref")
            variable = references[0].text if len(references) == 1 else None
            for row in present:
                bindings = row.findall(f"{IND_FACTS}var_ref")
                if any(field.get("status") == "error" for field in bindings):
                    return "error", "variable_binding"
                if (any(masked(field) for field in bindings)
                        or [field.text for field in bindings if field.get("status", "exists") == "exists"] != [variable]):
                    return "unknown", "variable_binding"
            if not variable or object_ref in self.other_instances:
                return "unknown", "variable_binding"
        absent, errors, uncollected = (existence.count(s) for s in ("does not exist", "error", "not collected"))
        if present and absent and not (errors or uncollected):
            self.item_counts[identifier] = {"existing": len(present), "absent": absent,
                                            "check": check, "check_existence": expected}
        existence_status = existence_result(expected, len(present), absent, errors, uncollected)
        if incomplete:
            if (expected == "none_exist" and present) or (expected == "only_one_exists" and len(present) > 1):
                return FALSE, "collection"
            if not present:
                return "unknown", "collection"
        elif existence_status != TRUE or expected == "none_exist":
            return existence_status, "collection"
        state_refs = [node.get("state_ref") for node in test.findall(f"{definition_ns}state")]
        if not state_refs:
            return ("unknown" if incomplete else TRUE), "collection"
        states = [self.states.get(reference) for reference in state_refs]
        if any(state is None or state.tag != f"{definition_ns}{kind}_state" for state in states):
            return "unknown", "state_missing"
        matches = [join_outcomes(
            [compare_state(kind, state, row, definition_ns, item_namespaces[row.tag], fields, self.state_variable)
             for state in states],
                                 test.get("state_operator", "AND")) for row in present]
        if errors:
            matches.append("error")
        if uncollected or incomplete:
            # An uncollected candidate may still change the decision.
            matches.append("unknown")
        result = aggregate(matches, check)
        if incomplete and result != FALSE and not (
            check == "at least one" and result == TRUE and expected in ("at_least_one_exists", "any_exist")
        ):
            return "unknown", "collection"
        return result, "unsupported" if result == SKIP else "comparison"

    def definition(self, identifier, path=(), depth=0):
        if identifier in path or depth >= 48:
            return SKIP, []
        if identifier not in self.results:
            definition = self.definitions.get(identifier)
            if definition is None:
                return "unknown", []
            trees = definition.findall(f"{DEF}criteria")
            if len(trees) != 1 or any(item.get("applicability_check", "false") not in ("false", "0")
                                      for item in trees[0].iter()):
                return SKIP, []
            self.results[identifier] = self.criteria(trees[0], (*path, identifier), depth + 1)
        return self.results[identifier]

    def criteria(self, node, path, depth=0):
        if node is None or depth >= 48:
            return SKIP, []
        evidence = []
        attributes = node.attrib
        if attributes.get("variable_instance", "1") != "1":
            result = SKIP
        elif node.tag == f"{DEF}criterion":
            test_ref = attributes.get("test_ref", "")
            result, reason = self.test_cache(test_ref)
            evidence = [{"id": test_ref, "result": result, "reason": reason}]
            if test_ref in self.item_counts:
                evidence[0]["items"] = self.item_counts[test_ref].copy()
        elif node.tag == f"{DEF}extend_definition":
            result, evidence = self.definition(attributes.get("definition_ref", ""), path, depth + 1)
        elif node.tag == f"{DEF}criteria":
            children, groups = [], []
            for child in node:
                if child.tag in (f"{DEF}criteria", f"{DEF}criterion", f"{DEF}extend_definition"):
                    part, details = self.criteria(child, path, depth + 1)
                    children.append(part)
                    groups.append((part, details))
                else:
                    children.append(SKIP)
            result = join_outcomes(children, attributes.get("operator", "AND"))
            evidence = bounded_evidence(groups, result)
        else:
            result = SKIP
        return negate(result, attributes.get("negate", "false")), evidence
