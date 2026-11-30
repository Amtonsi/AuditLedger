"""Compare AuditLedger to ScanOVAL using the same collected facts and rules."""

import argparse
import json
from collections import Counter
from pathlib import Path

from defusedxml.ElementTree import iterparse

from auditledger import oval, oval_evaluator


RESULTS = f"{{{oval.NS['r']}}}"


def saved_results(path):
    stack = []
    found = {}
    expected = [RESULTS + name for name in ("oval_results", "results", "system", "definitions")]
    for event, element in iterparse(path, events=("start", "end"), forbid_dtd=True):
        if event == "start":
            stack.append(element)
            continue
        if len(stack) == 5 and element.tag == RESULTS + "definition" and [n.tag for n in stack[:-1]] == expected:
            found[element.get("definition_id")] = element.get("result")
        stack.pop()
        if stack:
            stack[-1].remove(element)
    return found


def compare(definitions, facts, results):
    rules = definitions.read_bytes()
    native = saved_results(results)
    _, report = oval_evaluator.evaluate(facts.read_bytes(), rules, platform="windows")
    rows = {item["id"]: item for item in report["results"]}
    native_true = {key for key, status in native.items() if status == "true" and key in rows}
    reported_true = {key for key, row in rows.items() if row["result"] == "true"}
    missed = native_true - reported_true
    mismatches = Counter(rows[key]["result"] for key in missed)
    reasons = Counter(test.get("reason", "reported") for key in missed for test in rows[key]["tests"]
                      if test["result"] in ("unknown", "error", "not evaluated"))
    return {"definition_file": definitions.name, "same_host": report["host"], "vulnerability_definitions": len(rows),
            "scanoval_true": len(native_true), "auditledger_true": len(reported_true),
            "true_overlap": len(native_true & reported_true), "audit_only_true": len(reported_true - native_true),
            "missed_outcomes": dict(mismatches), "missed_test_reasons": dict(reasons),
            "sample_missed": [{"id": key, "references": rows[key]["references"], "status": rows[key]["result"]}
                              for key in sorted(missed)[:25]],
            "coverage": {key: value for key, value in report["evaluation"]["coverage"].items() if key != "examples"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("definitions", type=Path)
    parser.add_argument("facts", type=Path)
    parser.add_argument("results", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = compare(args.definitions, args.facts, args.results)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
    print({key: value for key, value in result.items() if key != "sample_missed"})


if __name__ == "__main__":
    main()
