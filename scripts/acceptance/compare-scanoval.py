"""Сравнивает AuditLedger со ScanOVAL на одних и тех же собранных фактах и правилах.

all_definition_results охватывает полный XML и отдельно считает строки без пары.
Счётчики scanoval_true, auditledger_true и missed_true относятся к строкам
отфильтрованного отчёта. Неполные или пропущенные ответы не считаются отрицательными.
"""

import argparse
import json
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from defusedxml.ElementTree import iterparse

from auditledger import oval, oval_evaluator
from scripts.acceptance.replay_scanoval import (
    CheckedStream, MAX_ARCHIVE, index_key, insert, validate_result_position,
)


RESULTS = f"{{{oval.NS['r']}}}"
DEFINITION = RESULTS + "definition"
TEST = RESULTS + "test"
TESTED_ITEM = RESULTS + "tested_item"
RESULT_FIELDS = {
    DEFINITION: {"definition_id", "version", "variable_instance", "result"},
    TEST: {"test_id", "version", "variable_instance", "result"},
    TESTED_ITEM: {"item_id", "result"},
}


def definition_key(identifier, version, instance, result):
    if not (all(isinstance(value, str) for value in (identifier, version, instance, result))
            and oval.DEFINITION_ID.fullmatch(identifier) and oval.POSITIVE.fullmatch(version)
            and oval.POSITIVE.fullmatch(instance) and result in oval.RESULT_LABELS):
        raise ValueError("Invalid definition, version, instance or result")
    return identifier, version, instance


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


def indexed_results(source):
    """Сохраняет версию определения и экземпляр переменной в ключе сравнения."""
    stack, found, sections = [], {}, set()
    tests, items = {}, {}
    for event, element in iterparse(source, events=("start", "end"), forbid_dtd=True):
        if event == "start":
            stack.append(element)
            validate_result_position(stack, sections)
            validate_row_fields(element, stack[-2].tag if len(stack) > 1 else None)
            continue
        if element.tag == DEFINITION:
            key = definition_key(element.get("definition_id"), element.get("version"),
                                 element.get("variable_instance", "1"), element.get("result"))
            if key in found:
                raise ValueError(f"Duplicate OVAL definition instance: {key}")
            found[key] = element.get("result")
        elif element.tag == TESTED_ITEM:
            item_id = element.get("item_id")
            if not item_id or item_id.strip() != item_id:
                raise ValueError("Invalid OVAL tested item identifier")
            insert(items, item_id, element.get("result"))
        elif element.tag == TEST:
            key = index_key("tests", element.get("test_id"), element.get("version"),
                            element.get("variable_instance", "1"))
            insert(tests, key, element.get("result"))
            # Item identifiers are unique within a test, not across tests.
            items.clear()
        stack.pop()
        if stack:
            stack[-1].remove(element)
    if not found:
        raise ValueError("No OVAL definition results to compare")
    return found


def compare(definitions, facts, results):
    rules = definitions.read_bytes()
    with results.open("rb") as source:
        stream = CheckedStream(source, MAX_ARCHIVE)
        native = indexed_results(stream)
        native_digest = stream.hexdigest()
    generated, report = oval_evaluator.evaluate(facts.read_bytes(), rules, platform="windows")
    engine_results = indexed_results(BytesIO(generated))
    rows = {}
    for item in report["results"]:
        key = definition_key(item.get("id"), item.get("version"), item.get("instance"), item.get("result"))
        if key in rows:
            raise ValueError("Duplicate definition instance in report")
        rows[key] = item
    native_true = {key for key in rows if native.get(key) == "true"}
    reported_true = {key for key, row in rows.items() if row["result"] == "true"}
    missed = native_true - reported_true
    absent_from_engine = native.keys() - engine_results.keys()
    absent_from_reference = engine_results.keys() - native.keys()
    # The human-facing report filters out inventory and other definition classes.
    # Compare whole XML result sets and check that the filtered view agrees with its source.
    common = engine_results.keys() & native.keys()
    disagreements = Counter((native[key], engine_results[key]) for key in common
                            if native[key] != engine_results[key])
    inconsistent_view = sum(engine_results.get(key) != row["result"] for key, row in rows.items())
    mismatches = Counter(rows[key]["result"] for key in missed)
    reasons = Counter(test.get("reason", "reported") for key in missed for test in rows[key]["tests"]
                      if test["result"] in ("unknown", "error", "not evaluated"))
    # A missing row has no verdict. A positive on just one side still counts
    # against positive parity, including classes outside the filtered report.
    reference_positive = {key for key, value in native.items() if value == "true"}
    engine_positive = {key for key, value in engine_results.items() if value == "true"}
    all_positive_disagreements = len(reference_positive ^ engine_positive)
    all_results = {
        "rows": len(native) + len(absent_from_reference), "paired": len(common),
        "different": disagreements.total(), "unpaired": len(absent_from_engine) + len(absent_from_reference),
        "opposite_boolean": disagreements["false", "true"] + disagreements["true", "false"],
        "reference_true": len(reference_positive), "auditledger_true": len(engine_positive),
        "true_overlap": len(reference_positive & engine_positive),
        "reference_only_true": len(reference_positive - engine_positive),
        "auditledger_only_true": len(engine_positive - reference_positive),
        "missing_from_engine_by_result": dict(sorted(Counter(native[k] for k in absent_from_engine).items())),
        "missing_from_reference_by_result": dict(sorted(Counter(engine_results[k] for k in absent_from_reference).items())),
    }
    positive_parity = not (all_positive_disagreements or absent_from_engine or absent_from_reference or missed
                           or reported_true - native_true or inconsistent_view)
    return {"definition_file": definitions.name, "same_host": report["host"], "vulnerability_definitions": len(rows),
            "rules_sha256": sha256(rules).hexdigest(), "facts_sha256": report["evaluation"]["facts_sha256"],
            "reference_sha256": native_digest, "reference_definitions_missing_from_engine": len(absent_from_engine),
            "engine_definitions_missing_from_reference": len(absent_from_reference),
            "vulnerability_definitions_missing_from_reference": len(rows.keys() - native.keys()),
            "all_definitions": len(engine_results), "reference_definitions": len(native),
            "all_definition_results": all_results,
            "report_disagreements": inconsistent_view,
            "sample_missing_from_engine": sorted(absent_from_engine)[:25],
            "sample_missing_from_reference": sorted(absent_from_reference)[:25],
            "scanoval_true": len(native_true), "auditledger_true": len(reported_true),
            "true_overlap": len(native_true & reported_true), "audit_only_true": len(reported_true - native_true),
            "missed_true": len(missed),
            "all_positive_disagreements": all_positive_disagreements,
            "positive_parity": positive_parity,
            "status_parity": positive_parity and not disagreements,
            "status_matches": len(common) - sum(disagreements.values()),
            "status_matches_boolean": sum(native[k] in ("true", "false") and native[k] == engine_results[k]
                                          for k in common),
            "status_disagreements": [{"reference": a, "auditledger": b, "count": count}
                                     for (a, b), count in sorted(disagreements.items())],
            "missed_outcomes": dict(mismatches), "missed_test_reasons": dict(reasons),
            "sample_missed": [{"id": key[0], "version": key[1], "instance": key[2],
                               "references": rows[key]["references"], "status": rows[key]["result"]}
                              for key in sorted(missed)[:25]],
            "coverage": {key: value for key, value in report["evaluation"].get("coverage", {}).items() if key != "examples"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("definitions", type=Path)
    parser.add_argument("facts", type=Path)
    parser.add_argument("results", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--require-positive-parity", action="store_true")
    parser.add_argument("--require-status-parity", action="store_true")
    args = parser.parse_args()
    result = compare(args.definitions, args.facts, args.results)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
    print({key: value for key, value in result.items() if key != "sample_missed"})
    if ((args.require_positive_parity and not result["positive_parity"]) or
            (args.require_status_parity and not result["status_parity"])):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
