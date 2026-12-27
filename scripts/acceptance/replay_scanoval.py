"""Offline conformance check for one archived Windows OVAL export and the two AuditLedger engines.

Use the Rust unit-test executable built from this checkout. It receives only
facts and rules. Reference decisions never enter either evaluation engine.
"""
import argparse
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path
import subprocess
import tempfile

from defusedxml.ElementTree import iterparse

from auditledger import oval, oval_altex, oval_evaluator, windows_platform


R, D, S, C = (f"{{{oval.NS[prefix]}}}" for prefix in "rdsc")
SECTIONS = {D + name for name in ("definitions", "tests", "objects", "states", "variables")}
BASE = (R + "oval_results", R + "results", R + "system")
RESULT_SECTIONS = {path[-1]: path for path in (
    BASE[:1], BASE[:2], BASE, (*BASE, R + "definitions"), (*BASE, R + "tests"),
)}
DEFINITION, TEST, TESTED_ITEM = R + "definition", R + "test", R + "tested_item"
RESULT_ROWS = {R + "definitions": DEFINITION, R + "tests": TEST}
RESULT_FIELDS = {
    DEFINITION: {"definition_id", "version", "variable_instance", "class", "result"},
    TEST: {"test_id", "version", "variable_instance", "result"},
    TESTED_ITEM: {"item_id", "result"},
}
RESULT_PATHS = {**RESULT_SECTIONS, **{row: (*RESULT_SECTIONS[section], row)
                                    for section, row in RESULT_ROWS.items()}}
# The archive embeds a complete rule set as well as the recorded outcomes.
# This is a streaming-only offline limit, separate from the web upload limit.
MAX_ARCHIVE = 384 * 1024 * 1024


class CheckedStream:
    """Hash exactly the bytes passed to the XML parser, including trailing whitespace."""

    def __init__(self, source, limit):
        self.source = source
        self.remaining = limit
        self.digest = hashlib.sha256()

    def read(self, size=-1):
        count = self.remaining + 1
        chunk = self.source.read(count if size < 0 else min(count, size))
        self.remaining -= len(chunk)
        if self.remaining < 0:
            raise ValueError("Archive exceeds permitted size")
        self.digest.update(chunk)
        return chunk

    def hexdigest(self):
        return self.digest.hexdigest()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def structure(node, depth=0):
    if depth > 64:
        raise ValueError("Excessive depth in archived XML")
    # Expanded names handle namespace aliases. Exclude layout whitespace,
    # but preserve whitespace in leaf values and mixed content.
    text = node.text or ""
    children = [(structure(child, depth + 1), child.tail if (child.tail or "").strip() else "")
                for child in node]
    return node.tag, sorted(node.attrib.items()), text if not children or text.strip() else "", children


def fingerprint(node):
    return sha(json.dumps(structure(node), ensure_ascii=False, separators=(",", ":")).encode())


def insert(index, key, value):
    if key in index:
        raise ValueError("Duplicate record in OVAL export")
    index[key] = value


def index_key(kind, identifier, version, instance="1"):
    pattern = oval.DEFINITION_ID if kind == "definitions" else oval.TEST_ID
    if not (pattern.fullmatch(identifier or "") and oval.POSITIVE.fullmatch(version or "")
            and oval.POSITIVE.fullmatch(instance or "")):
        raise ValueError("Invalid OVAL identifier, version or instance")
    return identifier, version, instance


def source_rules(document):
    rows = {}
    seen = set()
    for section in document:
        if section.tag in SECTIONS:
            if section.tag in seen:
                raise ValueError("Duplicate rule section")
            seen.add(section.tag)
            for obj in section:
                insert(rows, (section.tag, obj.get("id")), fingerprint(obj))
    if not rows:
        raise ValueError("Empty definitions document")
    return rows


def source_facts(document):
    rows = {}
    for child in document:
        if child.tag == S + "generator":
            # These exports are saved seconds apart. Keep the generator identity
            # and schema version, ignoring only its timestamp for fact equality.
            timestamps = child.findall(C + "timestamp")
            if len(timestamps) > 1:
                raise ValueError("Duplicate generator timestamp")
            insert(rows, child.tag, (sorted(child.attrib.items()),
                                     [fingerprint(item) for item in child if item.tag != C + "timestamp"]))
        else:
            insert(rows, child.tag, fingerprint(child))
    if not {S + "system_info", S + "system_data", S + "collected_objects"} <= rows.keys():
        raise ValueError("Incomplete system characteristics document")
    return rows


def read_result(element, index, kind):
    attr = "definition_id" if kind == "definitions" else "test_id"
    key = index_key(kind, element.get(attr), element.get("version"), element.get("variable_instance", "1"))
    insert(index[kind], key, element.get("result"))
    if kind == "tests":
        tested = {}
        for item in element.findall(TESTED_ITEM):
            insert(tested, item.get("item_id"), item.get("result"))
        index["items"][key] = tested
        index["checks"][key] = (element.get("check_existence", "at_least_one_exists"), element.get("check"))


def validate_row_fields(element, parent):
    if element.tag == TESTED_ITEM and parent != TEST:
        raise ValueError("Misplaced OVAL tested item")
    if parent == TEST and element.tag != TESTED_ITEM and element.tag.rsplit("}", 1)[-1] == "tested_item":
        raise ValueError("Inconsistent OVAL tested item namespace")
    fields = RESULT_FIELDS.get(element.tag)
    if fields is None:
        return
    # OVAL row attributes are unqualified. In particular, a qualified
    # variable_instance must never silently turn into the default instance 1.
    if any(name.startswith("{") and name.rsplit("}", 1)[-1] in fields for name in element.attrib):
        raise ValueError("Ambiguous OVAL result attributes")
    if element.get("result") not in oval.RESULT_LABELS:
        raise ValueError("Unknown OVAL outcome")
    if element.tag == TESTED_ITEM:
        item_id = element.get("item_id")
        if not item_id or item_id.strip() != item_id:
            raise ValueError("Invalid OVAL tested item identifier")


def validate_result_position(stack, seen):
    """Reject hidden or split result rows before discarding or retaining XML subtrees."""
    if len(stack) > 64:
        raise ValueError("Excessive depth in OVAL results")
    validate_row_fields(stack[-1], stack[-2].tag if len(stack) > 1 else None)
    tag = stack[-1].tag
    if len(stack) > 1:
        row = RESULT_ROWS.get(stack[-2].tag)
        if row is not None and row != tag:
            raise ValueError("Unexpected entry in OVAL result section")
    # The archive also embeds definitions in the rules namespace. The same
    # local names there are legal, but cannot stand in for a result section.
    expected = RESULT_PATHS.get(tag)
    if expected is None:
        if len(stack) <= 4:
            similar = RESULT_SECTIONS.get(R + tag.rsplit("}", 1)[-1])
            if similar and tuple(n.tag for n in stack[:-1]) == similar[:-1]:
                raise ValueError("Inconsistent OVAL results namespace")
        return
    if len(stack) != len(expected) or tuple(n.tag for n in stack) != expected:
        raise ValueError("Misplaced OVAL result row or section")
    if tag in RESULT_SECTIONS:
        if tag in seen:
            raise ValueError("Duplicate OVAL result section")
        seen.add(tag)


def reference(stream):
    """Retain a single rule or result at a time, plus the embedded characteristics."""
    index = {"definitions": {}, "tests": {}, "items": {}, "checks": {}, "rules": {}}
    stack = []
    systems = rules = sections = nodes = 0
    seen, result_sections = set(), set()
    selected = None
    for event, node in iterparse(stream, ("start", "end"), forbid_dtd=True):
        if event == "start":
            nodes += 1
            stack.append(node)
            if nodes > 8_000_000:
                raise ValueError("Excessive node count")
            validate_result_position(stack, result_sections)
            if selected is not None:
                continue
            path = tuple(n.tag for n in stack)
            if path[:-1] == (BASE[0], D + "oval_definitions") and path[-1] in SECTIONS:
                if path in seen:
                    raise ValueError("Duplicate archive section")
                seen.add(path)
            if path == BASE:
                systems += 1
            elif path == (BASE[0], D + "oval_definitions"):
                rules += 1
            elif len(path) == 4 and path[:2] == (BASE[0], D + "oval_definitions") and path[2] in SECTIONS:
                selected = ("rule", len(path))
            elif path == (*BASE, S + "oval_system_characteristics"):
                sections += 1
                selected = ("facts", len(path))
            elif path == (*BASE, R + "definitions", R + "definition"):
                selected = ("definitions", len(path))
            elif path == (*BASE, R + "tests", R + "test"):
                selected = ("tests", len(path))
            continue
        if selected is not None:
            kind, depth = selected
            if len(stack) > depth:
                stack.pop()
                continue
            if kind == "rule":
                insert(index["rules"], (stack[-2].tag, node.get("id")), fingerprint(node))
            elif kind == "facts":
                index["facts"] = source_facts(node)
                index["timestamp"] = node.findtext(f"{S}generator/{C}timestamp")
            else:
                read_result(node, index, kind)
            selected = None
        stack.pop()
        if stack:
            stack[-1].remove(node)
    if (systems, rules, sections) != (1, 1, 1) or not index["definitions"] or not index["tests"]:
        raise ValueError("Expected one complete OVAL export with embedded rules, facts, definitions and tests")
    return index


def validate_inputs(reference_data, facts, rules):
    if source_facts(facts) != reference_data["facts"]:
        raise ValueError("The supplied facts do not match the characteristics embedded in the reference")
    if source_rules(rules) != reference_data["rules"]:
        raise ValueError("The supplied rules do not match the definitions embedded in the reference")


def outcomes(engine):
    rows = {"tests": {}, "definitions": {}}
    for kind, evaluate in (("definitions", engine.definition), ("tests", engine.test_cache)):
        for identifier, obj in getattr(engine, kind).items():
            key = index_key(kind, identifier, obj.get("version"))
            insert(rows[kind], key, evaluate(identifier)[0])
    return rows


def native_outcomes(executable, facts, rules):
    with tempfile.TemporaryDirectory(prefix="oval-replay-") as path:
        root = Path(path)
        (root / "facts.xml").write_bytes(facts)
        (root / "definitions.xml").write_bytes(rules)
        subprocess.run([str(executable.resolve(strict=True)), "--exact", "oval_altex::tests::native_recorded_replay",
                        "--test-threads=1"], check=True, timeout=600, cwd=root, stdin=subprocess.DEVNULL,
                       env={**os.environ, "AUDITLEDGER_QA_REPLAY_DIR": str(root)},
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads((root / "native.json").read_bytes())
    if (data["facts_sha256"], data["rules_sha256"]) != (sha(facts), sha(rules)):
        raise ValueError("Native replay used different inputs")
    rows = {"tests": {}, "definitions": {}}
    for kind, index in rows.items():
        for row in data[kind]:
            if row[3] not in oval.RESULT_LABELS:
                raise ValueError("Invalid native outcome")
            insert(index, index_key(kind, *row[:3]), row[3])
    rows["coverage"] = data["coverage"]
    rows["definitions_round_trip"] = data.get("definitions_round_trip") is True
    return rows


def report_outcomes(characteristics, definitions):
    """Run the XML serializer and normal report parser, including policy results."""
    payload, _ = oval_evaluator.recorded_results(characteristics, definitions, "AuditLedger Windows OVAL")
    parsed = oval.parse(payload, definitions)
    actual = {}
    for kind in ("results", "policy_results"):
        for row in parsed[kind]:
            insert(actual, index_key("definitions", row["id"], row["version"], row["instance"]), row["result"])
    return actual


def summarize(expected, actual):
    common = expected.keys() & actual.keys()
    # Keep exact status equality separate from two conclusive Boolean answers.
    transitions = Counter((expected[k], actual[k]) for k in common)
    matches = {status: transitions.pop((status, status), 0) for status in sorted(oval.RESULT_LABELS)}
    changed = sum(transitions.values())
    return {"matched": len(common) - changed, "matched_by_result": matches,
            "matched_boolean": matches["true"] + matches["false"], "different": changed,
            "missing": len(expected.keys() - actual.keys()), "extra": len(actual.keys() - expected.keys()),
            "changes": [{"from": x, "to": y, "count": count} for (x, y), count in sorted(transitions.items())]}


def mixed_file_evidence(engine, archived, key):
    """Explain only a fully documented mixed selection. No test ID exceptions."""
    identifier, version, instance = key
    rule = engine.tests.get(identifier)
    if (rule is None or rule.tag != oval_altex.WIN_DEF + "file_test" or rule.get("version") != version
            or instance != "1" or archived["checks"].get(key) != ("at_least_one_exists", "all")
            or rule.get("check_existence", "at_least_one_exists") != "at_least_one_exists"
            or rule.get("check") != "all" or rule.find(oval_altex.WIN_DEF + "state") is None):
        return None
    objects = rule.findall(oval_altex.WIN_DEF + "object")
    if len(objects) != 1:
        return None
    obj = objects[0].get("object_ref")
    record = engine.collected.get((obj, instance))
    if record is None or record.get("flag") != "complete" or obj in engine.other_instances:
        return None
    ids = [n.get("item_ref") for n in record.findall(S + "reference")]
    tested = archived["items"][key]
    if len(ids) != len(tested) or set(ids) != tested.keys():
        return None
    counts = Counter()
    for item_id, outcome in tested.items():
        item = engine.items.get(item_id)
        if item is None or item.tag != oval_altex.WIN_FACTS + "file_item":
            return None
        pair = item.get("status", "exists"), outcome
        if pair not in (("exists", "true"), ("does not exist", "false")):
            return None
        counts[pair[0]] += 1
    if counts["exists"] and counts["does not exist"]:
        return {"code": "all_on_existing_files", "existing_passed": counts["exists"],
                "absent_reported_false": counts["does not exist"]}
    return None


def differences(archived, python, native, engine):
    examples, reasons = [], Counter()
    for key in sorted(archived["tests"].keys() & python["tests"].keys() & native["tests"].keys()):
        a, b, c = (source["tests"][key] for source in (archived, python, native))
        if a == b == c:
            continue
        detail = mixed_file_evidence(engine, archived, key) if a == "false" and b == c == "true" else None
        reasons[detail["code"] if detail else "unclassified"] += 1
        if len(examples) < 25:
            examples.append({"id": key[0], "version": key[1], "instance": key[2],
                             "reference": a, "python": b, "rust": c, "evidence": detail})
    return {"totals": dict(reasons), "examples": examples}


def bounded_read(path, limit):
    if not 0 < path.stat().st_size <= limit:
        raise ValueError("XML file outside permitted size range")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("XML file changed during read")
    return data


def unique_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError("Duplicate field in saved inventory")
        data[key] = value
    return data


def saved_inventory(snapshot):
    """Only the agent report goes to the isolated engine. Drop old OVAL decisions."""
    raw = bounded_read(snapshot, 256 * 1024 * 1024)
    data = json.loads(raw, object_pairs_hook=unique_object)
    report = data.get("report") if isinstance(data, dict) else None
    if not isinstance(report, dict) or report.get("platform") != "windows":
        raise ValueError("Expected an exported Windows snapshot")
    for field in ("windows_oval", "linux_oval", "linux_cpe", "evaluation"):
        report.pop(field, None)
    inventory = json.dumps(report, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if len(inventory) > 128 * 1024 * 1024:
        raise ValueError("Inventory exceeds permitted size")
    return sha(raw), inventory


def summary_system(source):
    """Assign a public family label only to a consistent, known workstation build."""
    product_type = source.get("product_type")
    if (source.get("role") != "workstation"
            or product_type is not None and (type(product_type) is not int or product_type != 1)
            or not isinstance(source.get("os", ""), str)):
        return None
    try:
        profile = windows_platform.from_report(source)
    except (AttributeError, TypeError):
        # Optional metadata must not prevent the standalone replay of other inputs.
        return None
    if not profile or "server" in profile.installation_type:
        return None
    # Do not infer an unknown build from the caption alone.
    if profile.build[2] not in windows_platform.CLIENT_BUILDS.get(profile.build[:2], {}):
        return None
    return {"Windows 7": "windows7", "Windows 10": "windows10"}.get(profile.family)


def snapshot_outcomes(executable, snapshot, rules, expected, *, reference_facts=None, history_archive=None,
                      rule_document=None, reference_tests=None, path_counts=None):
    """No reference facts are copied into this process or its temporary directory."""
    digest, inventory = saved_inventory(snapshot)
    if reference_facts is not None:
        from .registry_evidence import require_same_system

        source = json.loads(inventory)
        require_same_system(reference_facts, source)
        system = summary_system(source)
        del source
    else:
        system = None
    with tempfile.TemporaryDirectory(prefix="oval-inventory-") as path:
        root = Path(path)
        (root / "inventory.json").write_bytes(inventory)
        (root / "definitions.xml").write_bytes(rules)
        subprocess.run([str(executable.resolve(strict=True)), "--exact", "oval_windows_facts::tests::native_snapshot_replay",
                        "--test-threads=1"], check=True, timeout=600, cwd=root, stdin=subprocess.DEVNULL,
                       env={**os.environ, "AUDITLEDGER_QA_SNAPSHOT_REPLAY_DIR": str(root)},
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads((root / "native.json").read_bytes())
    if (data["inventory_sha256"], data["rules_sha256"]) != (sha(inventory), sha(rules)):
        raise ValueError("Snapshot replay used different inputs")
    index = {}
    for row in data["definitions"]:
        if row[3] not in oval.RESULT_LABELS:
            raise ValueError("Invalid snapshot outcome")
        insert(index, index_key("definitions", *row[:3]), row[3])
    comparison = summarize(expected, index)
    result = {"snapshot_sha256": digest, "inventory_sha256": sha(inventory), "summary_system": system,
              "host_version_architecture_match": True if reference_facts is not None else None,
              "same_state_proven": False, "coverage": data["coverage"], "registry_views": data["registry_views"],
              "counts": dict(Counter(index.values())), "definitions": comparison,
              "equal_outcomes": not any(comparison[key] for key in ("different", "missing", "extra"))}
    if rule_document is not None and reference_tests is not None and "trace" in data:
        # Join the two status maps only after the independent process exits.
        from .unknown_evidence import diagnostic_rows

        result["unknown_evidence"] = diagnostic_rows(
            rule_document, reference_facts, reference_tests, expected, index, data["trace"], data.get("object_flags"),
            path_counts=path_counts
        )
    elif path_counts is not None:
        # Older native responses lack a trace. Never infer test membership from the rules alone.
        for change in comparison["changes"]:
            if change["from"] in ("true", "false") and change["to"] == "unknown":
                path_counts[change["from"], frozenset()] += change["count"]
    if history_archive is not None:
        from .snapshot_history import compare

        # Access old outcomes only after the independent engine has exited.
        raw = bounded_read(snapshot, 256 * 1024 * 1024)
        if sha(raw) != digest:
            raise ValueError("Saved snapshot changed during replay")
        old = json.loads(raw, object_pairs_hook=unique_object)["report"].get("windows_oval")
        result["history"] = compare(old, history_archive, sha(rules), expected, index)
    return result


def collection_errors(rules, facts, diagnostics):
    """Count each requested (id, version) once, even across messages or variable instances."""
    objects = facts.findall(f"{S}collected_objects/{S}object")
    flags = defaultdict(set)
    for row in objects:
        flags[row.get("id"), row.get("version")].add(row.get("flag"))
    requested = {(obj.get("id"), obj.get("version")) for obj in rules.findall(f"{D}objects/*")}
    errors = {key for key, states in flags.items() if key in requested and "error" in states}
    links = oval_evaluator.collection_links(objects, flags)
    absent = {key for key in errors if "does not exist" in links.get(key, ())}
    failed = {key for key in errors if "error" in links.get(key, ())}
    if (len(errors), len(absent), len(failed)) != (
            diagnostics["error"], diagnostics["mentions_absence"], diagnostics["mentions_error"]):
        raise ValueError("Inconsistent collection error counts")
    linked = absent | failed
    return {"objects": len(errors), "linked": len(linked), "mentions_both": len(absent & failed),
            "other": len(errors - linked)}


def replay(definitions, facts, results, native_test, snapshot=None, inventory=None, history_archive=None):
    if history_archive is not None and snapshot is None:
        raise ValueError("History requires a saved Windows snapshot")
    rules_bytes = bounded_read(definitions, oval.MAX_DEFINITIONS_FILE)
    facts_bytes = bounded_read(facts, oval.MAX_RESULTS_FILE)
    if not 0 < results.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("Unexpected archive size")
    with results.open("rb") as source:
        stream = CheckedStream(source, MAX_ARCHIVE)
        archived = reference(stream)
        reference_hash = stream.hexdigest()
    rules = oval_evaluator.definitions_document(rules_bytes)
    characteristics = oval_evaluator.characteristics_document(facts_bytes)
    validate_inputs(archived, characteristics, rules)
    native = native_outcomes(native_test, facts_bytes, rules_bytes)
    engine = oval_altex.Evaluation(rules, characteristics)
    python = outcomes(engine)
    coverage = oval_evaluator.coverage(rules, characteristics)
    coverage.pop("examples", None)
    if coverage != native["coverage"]:
        raise ValueError("Rust and Python disagree about collection coverage")
    round_trip = native.get("definitions_round_trip") is True
    if "diagnostics" in coverage and not round_trip:
        raise ValueError("Rust must confirm the Windows definition round-trip after XML serialization")
    if report_outcomes(characteristics, rules) != python["definitions"]:
        raise ValueError("Report changed definition outcomes during serialization")
    comparison = {}
    for label, first, second in (("reference_python", archived, python), ("reference_rust", archived, native),
                                 ("python_rust", python, native)):
        comparison[label] = {kind: summarize(first[kind], second[kind]) for kind in ("definitions", "tests")}
    exact = {kind: all(comparison[name][kind]["matched"] == len(archived[kind])
                       and not any(comparison[name][kind][field] for field in ("different", "missing", "extra"))
                       for name in comparison) for kind in ("definitions", "tests")}
    timestamp = characteristics.findtext(f"{S}generator/{C}timestamp")
    report = {"schema": "auditledger.oval-replay/1", "rules_sha256": sha(rules_bytes),
            "facts_sha256": sha(facts_bytes), "reference_sha256": reference_hash,
            "same_rule_content": True, "same_fact_content": True, "coverage": coverage,
            "report_round_trip": {"python": True, "rust": round_trip},
            "generator_timestamp_equal": timestamp == archived["timestamp"] if timestamp and archived["timestamp"] else None,
            "definitions": len(archived["definitions"]), "tests": len(archived["tests"]),
            "exact": exact, "comparisons": comparison,
            "test_differences": differences(archived, python, native, engine)}
    if "diagnostics" in coverage:
        report["collection_errors"] = collection_errors(rules, characteristics, coverage["diagnostics"])
    path_counts = Counter() if snapshot is not None and inventory is not None else None
    if snapshot is not None:
        report["independent_snapshot"] = snapshot_outcomes(
            native_test, snapshot, rules_bytes, archived["definitions"],
            reference_facts=characteristics, history_archive=history_archive,
            rule_document=rules, reference_tests=archived["tests"], path_counts=path_counts
        )
    if inventory is not None:
        from auditledger import managed_inventory
        from .registry_evidence import compare_registry, standalone

        # Compare original observations only after both engines have finished.
        # Never fill holes in either historical input with a later snapshot.
        raw = bounded_read(inventory, 128 * 1024 * 1024)
        source = standalone(json.loads(raw, object_pairs_hook=unique_object), managed_inventory.windows_report)
        report["registry_comparison"] = {
            "snapshot_sha256": sha(raw), "summary_system": summary_system(source),
            **compare_registry(rules, characteristics, source)
        }
        if path_counts is not None:
            from .unknown_evidence import later_registry_coverage

            report["later_registry_coverage"] = later_registry_coverage(rules, path_counts, source)
    return report


def checked_pair(source, expected):
    """Return actual row count and exactness, retaining legitimate missing/extra rows."""
    from .summarize_replays import count, paired_results, require

    data, cells = paired_results(source)
    actual = data["rows"] + count(source["extra"])
    require(data["rows"] + count(source["missing"]) == expected, "reference rows")
    return actual, data["matched"] == expected == actual, data, cells


def strict_match(report, *, snapshot, inventory, history):
    """Require explicit proof of every requested comparison, even for a mismatch."""
    from . import summarize_replays as checks

    exact = report["exact"]
    if not isinstance(exact, dict) or exact.keys() != {"definitions", "tests"}:
        raise ValueError("Missing same-facts comparison")
    pairs = report["comparisons"]
    reference = None
    for kind, claimed in exact.items():
        n = checks.count(report[kind])
        checks.require(n > 0, "empty reference")
        python_size, py, _, _ = checked_pair(pairs["reference_python"][kind], n)
        rust_size, rs, _, _ = checked_pair(pairs["reference_rust"][kind], n)
        actual, engines, _, _ = checked_pair(pairs["python_rust"][kind], python_size)
        checks.require(actual == rust_size and claimed is (py and rs and engines), "same-facts flag")
        if claimed:
            # The three status distributions must agree. Aggregates alone cannot
            # establish which individual rows matched.
            _, distribution = checks.same_facts(report, kind)
            if kind == "definitions":
                reference = distribution
    matched = all(exact.values())
    if snapshot != ("independent_snapshot" in report) or inventory != ("registry_comparison" in report):
        raise ValueError("Unexpected comparison set")
    if snapshot:
        independent = report["independent_snapshot"]
        _, equal, stats, cells = checked_pair(independent["definitions"], report["definitions"])
        checks.require(independent["equal_outcomes"] is equal, "independent result")
        if reference is not None and not independent["definitions"]["missing"]:
            checks.require(reference == checks.marginal(cells, 0), "independent reference")
        if (equal or "counts" in independent) and not independent["definitions"]["extra"]:
            checks.require(checks.histogram(independent["counts"], checks.RESULTS) == checks.marginal(cells, 1),
                           "independent distribution")
        checks.require(history == ("history" in independent), "history selection")
        if history:
            checks.history(independent["history"], stats, cells)
        matched = matched and equal
    if inventory:
        registry = report["registry_comparison"]
        if "diagnostics" in report.get("coverage", {}):
            base = checks.coverage(report["coverage"])
            records = checks.registry(registry, base)
            checks.require(records["literal_objects"] + records["excluded_registry_objects"] <= base["objects"],
                           "registry object count")
        else:
            checks.registry_counts(registry)
        matched = matched and 0 < registry["literal_objects"] == registry["exact"]
    return matched


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("definitions", "facts", "results", "native-test", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--snapshot", type=Path,
                        help="Independently replay a Windows agent export. Identical host state is not assumed.")
    parser.add_argument("--inventory", type=Path,
                        help="Compare literal registry evidence from a separate standalone Windows inventory.")
    parser.add_argument("--history-archive", type=Path,
                        help="With --snapshot, compare the stored outcomes using the original FSTEC ZIP.")
    args = parser.parse_args()
    if args.history_archive is not None and args.snapshot is None:
        parser.error("--history-archive requires --snapshot")
    if args.output.exists():
        parser.error("Choose a new output file")
    report = replay(args.definitions, args.facts, args.results, args.native_test, args.snapshot,
                    args.inventory, args.history_archive)
    try:
        matched = strict_match(report, snapshot=args.snapshot is not None, inventory=args.inventory is not None,
                               history=args.history_archive is not None)
        summary = {key: report[key] for key in ("definitions", "tests", "exact")}
        primary = report["comparisons"]["reference_rust"]
        summary["reference_rust"] = {
            kind: {key: primary[kind][key] for key in ("matched", "matched_boolean", "matched_by_result")}
            for kind in ("definitions", "tests")
        }
    except (AttributeError, KeyError, TypeError, ValueError):
        parser.error("Incomplete or inconsistent replay report")
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, ensure_ascii=False)
        output.write("\n")
    print(json.dumps(summary))
    # Even a documented disagreement must result in a non-zero strict check.
    independent = report.get("independent_snapshot")
    if independent:
        print(json.dumps({"snapshot_definitions": independent["definitions"]}))
        if "history" in independent:
            print(json.dumps({"history": {k: independent["history"][k] for k in ("fixed", "regressed")}}))
    registry = report.get("registry_comparison")
    if registry:
        print(json.dumps({"registry": registry["counts"]}))
    return 0 if matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
