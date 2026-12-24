"""Сравнивает AuditLedger со ScanOVAL на одних и тех же собранных фактах и правилах."""

import argparse
import json
from collections import Counter
from hashlib import file_digest, sha256
from io import BytesIO
from pathlib import Path

from defusedxml.ElementTree import iterparse

from auditledger import oval, oval_evaluator


RESULTS = f"{{{oval.NS['r']}}}"


def indexed_results(source):
    """Сохраняет версию определения и экземпляр переменной в ключе сравнения."""
    stack, found = [], {}
    expected = [RESULTS + name for name in ("oval_results", "results", "system", "definitions")]
    for event, element in iterparse(source, events=("start", "end"), forbid_dtd=True):
        if event == "start":
            stack.append(element)
            continue
        if len(stack) == 5 and element.tag == RESULTS + "definition" and [n.tag for n in stack[:-1]] == expected:
            key = (element.get("definition_id"), element.get("version"), element.get("variable_instance", "1"))
            if key in found:
                raise ValueError(f"Duplicate OVAL definition instance: {key}")
            found[key] = element.get("result")
        stack.pop()
        if stack:
            stack[-1].remove(element)
    return found


def compare(definitions, facts, results):
    rules = definitions.read_bytes()
    native = indexed_results(results)
    generated, report = oval_evaluator.evaluate(facts.read_bytes(), rules, platform="windows")
    engine_results = indexed_results(BytesIO(generated))
    rows = {(item["id"], item["version"], item["instance"]): item for item in report["results"]}
    native_true = {key for key in rows if native.get(key) == "true"}
    reported_true = {key for key, row in rows.items() if row["result"] == "true"}
    missed = native_true - reported_true
    absent_from_engine = native.keys() - engine_results.keys()
    absent_from_reference = rows.keys() - native.keys()
    disagreements = Counter((native[key], row["result"]) for key, row in rows.items()
                            if key in native and native[key] != row["result"])
    mismatches = Counter(rows[key]["result"] for key in missed)
    reasons = Counter(test.get("reason", "reported") for key in missed for test in rows[key]["tests"]
                      if test["result"] in ("unknown", "error", "not evaluated"))
    positive_parity = not (absent_from_engine or absent_from_reference or missed or reported_true - native_true)
    with results.open("rb") as source:
        native_digest = file_digest(source, "sha256").hexdigest()
    return {"definition_file": definitions.name, "same_host": report["host"], "vulnerability_definitions": len(rows),
            "rules_sha256": sha256(rules).hexdigest(), "facts_sha256": report["evaluation"]["facts_sha256"],
            "reference_sha256": native_digest, "reference_definitions_missing_from_engine": len(absent_from_engine),
            "vulnerability_definitions_missing_from_reference": len(absent_from_reference),
            "sample_missing_from_engine": sorted(absent_from_engine)[:25],
            "sample_missing_from_reference": sorted(absent_from_reference)[:25],
            "scanoval_true": len(native_true), "auditledger_true": len(reported_true),
            "true_overlap": len(native_true & reported_true), "audit_only_true": len(reported_true - native_true),
            "missed_true": len(missed),
            "positive_parity": positive_parity,
            "status_parity": positive_parity and not disagreements,
            "status_matches": len(rows) - len(absent_from_reference) - sum(disagreements.values()),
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
