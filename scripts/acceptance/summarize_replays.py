"""Aggregate four complete Windows replay reports without publishing private identifiers.

Input files use windows{7,10}-part{1,2}.json. The matrix is indexed first by
archive status and then by agent status. A successful export verifies count
consistency only. Differences from the archive are retained, including those
on individual tests. The files do not establish simultaneous collection.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re


RESULTS = ("false", "true", "unknown", "not evaluated", "not applicable", "error")
CLASSES = ("inventory", "vulnerability", "compliance", "patch", "miscellaneous", "other")
EXACT = ("absent", "typed_value", "key")
REPRESENTATION = ("expanded_representation", "absent_default_representation")
UNRESOLVED = ("missing_reference", "ambiguous_reference", "incomplete_reference", "missing_observation",
              "unavailable_observation", "presence_difference", "type_or_value_difference")


def require(valid, field):
    if not valid:
        raise ValueError(f"Missing or inconsistent replay data ({field})")


def count(value):
    require(type(value) is int and value >= 0, "count")
    return value


def select(source, *keys):
    return {key: count(source[key]) for key in keys}


def histogram(source, labels):
    require(isinstance(source, dict) and source.keys() <= set(labels), "histogram")
    return {key: count(source.get(key, 0)) for key in labels}


def groups(rows, *fields):
    require(isinstance(rows, list), "groups")
    seen = set()
    for row in rows:
        key = tuple(row[field] for field in fields)
        n = count(row["count"])
        require(n and key not in seen, "empty or repeated group")
        seen.add(key)
        yield key, n


def paired_results(source):
    """Validate the common rows before a caller applies its own coverage policy."""
    counts = select(source, "matched", "matched_boolean", "different")
    matched = select(source["matched_by_result"], *RESULTS)
    require(len(source["matched_by_result"]) == len(RESULTS) and sum(matched.values()) == counts["matched"]
            and matched["true"] + matched["false"] == counts["matched_boolean"], "matches")
    cells = Counter({(label, label): n for label, n in matched.items()})
    for (old, new), n in groups(source["changes"], "from", "to"):
        require(old in RESULTS and new in RESULTS and old != new, "result transition")
        cells[old, new] = n
    require(cells.total() == counts["matched"] + counts["different"], "paired rows")
    return {"rows": cells.total(), **counts, "matched_by_result": matched}, cells


def comparison(source, size):
    require(count(source["missing"]) == count(source["extra"]) == 0, "missing or extra rows")
    counts, cells = paired_results(source)
    require(counts["rows"] == size > 0, "row total")
    return counts, cells


def marginal(cells, index):
    return {label: sum(n for pair, n in cells.items() if pair[index] == label) for label in RESULTS}


def same_facts(doc, kind):
    # Only publish a single common figure when both engines agree on every input row.
    size = count(doc[kind])
    counts, cells = comparison(doc["comparisons"]["reference_rust"][kind], size)
    require((counts, cells) == comparison(doc["comparisons"]["reference_python"][kind], size), kind)
    engines, _ = comparison(doc["comparisons"]["python_rust"][kind], size)
    require(engines["matched"] == size and engines["matched_by_result"] == marginal(cells, 1), "engine agreement")
    require(doc["exact"][kind] is (counts["different"] == 0), "exact")
    return counts, marginal(cells, 0)


def coverage(source):
    data = select(source, "available", "incomplete", "missing")
    data["objects"] = sum(data.values())
    details = source["diagnostics"]
    data.update(select(details, "confirmed_absent", "not_applicable", "error", "not_collected", "partial",
                       "mentions_absence", "mentions_error"))
    require(data["confirmed_absent"] + data["not_applicable"] <= data["available"]
            and data["error"] + data["not_collected"] + data["partial"] == data["incomplete"]
            and max(data["mentions_absence"], data["mentions_error"]) <= data["error"], "coverage")
    require(sum(map(count, details["gaps"].values())) == data["incomplete"] + data["missing"], "gaps")
    return data


def collection_errors(source, data):
    errors = select(source, "objects", "linked", "mentions_both", "other")
    both = errors["mentions_both"]
    require(both <= min(data["mentions_absence"], data["mentions_error"])
            and errors["linked"] == data["mentions_absence"] + data["mentions_error"] - both
            and errors["objects"] == data["error"] == errors["linked"] + errors["other"], "collection errors")
    return errors


def history(source, data, cells):
    stats = select(source, "rows", "before_different", "after_different", "fixed", "regressed")
    changed = Counter()
    fixed = regressed = 0
    for (ref, old, new), n in groups(source["changes"], "reference", "before", "current"):
        require(old in RESULTS and old != new, "history status")
        changed[ref, new] += n
        if new == ref:
            fixed += n
        if old == ref:
            regressed += n
    require(changed <= cells and stats["rows"] == data["rows"] and stats["after_different"] == data["different"]
            and stats["fixed"] == fixed and stats["regressed"] == regressed
            and stats["before_different"] == data["different"] + fixed - regressed, "history")
    opposite = Counter()
    classes = dict.fromkeys(CLASSES, 0)
    for (ref, new, unchanged, kind), n in groups(source["opposite"], "reference", "current", "unchanged", "class"):
        require({ref, new} == {"true", "false"} and type(unchanged) is bool and kind in classes, "opposite group")
        opposite[ref, new, unchanged] += n
        classes[kind] += n
    for ref, new in (("true", "false"), ("false", "true")):
        require(opposite[ref, new, False] == changed[ref, new]
                and opposite[ref, new, True] == cells[ref, new] - changed[ref, new], "opposite count")
    return {**stats, "opposite": opposite.total(), "opposite_by_class": classes,
            "unchanged_opposite": sum(n for (_, _, same), n in opposite.items() if same)}


def registry_counts(source):
    counts = histogram(source["counts"], EXACT + REPRESENTATION + UNRESOLVED)
    require(sum(counts.values()) == count(source["literal_objects"]), "literal registry coverage")
    for key, labels in (("exact", EXACT), ("representation_differences", REPRESENTATION), ("unresolved", UNRESOLVED)):
        require(sum(counts[label] for label in labels) == count(source[key]), "registry results")
    return counts


def registry(source, base):
    data = select(source, "literal_objects", "excluded_registry_objects", "exact", "representation_differences",
                  "unresolved")
    counts = registry_counts(source)
    require(data["literal_objects"] > 0, "literal registry coverage")
    # A literal address has one reference object. Only its "does not exist"
    # flag can confirm absence, and actual values require a complete object.
    present = (counts["typed_value"] + counts["key"] + data["representation_differences"]
               + counts["type_or_value_difference"])
    applicable = base["available"] - base["not_applicable"]
    require(counts["absent"] <= base["confirmed_absent"]
            and present <= applicable - base["confirmed_absent"]
            and present + counts["absent"] + counts["presence_difference"] <= applicable
            and counts["missing_reference"] <= base["missing"]
            and data["literal_objects"] - counts["missing_reference"] <= base["objects"] - base["missing"],
            "registry reference coverage")
    return {**data, "counts": counts}


def part(doc, index, system):
    require(doc["schema"] == "auditledger.oval-replay/1" and doc["same_rule_content"] is True
            and doc["same_fact_content"] is True and doc["report_round_trip"]["python"] is True
            and doc["report_round_trip"]["rust"] is True, "same inputs and XML round trips")
    saved, fresh = doc["independent_snapshot"], doc["registry_comparison"]
    for source in (saved, fresh):
        require(source["summary_system"] == system and source["host_version_architecture_match"] is True
                and source["same_state_proven"] is False, "system")
    require(count(saved["history"]["profile_index"]) == index, "profile order")
    definitions, reference = same_facts(doc, "definitions")
    tests, _ = same_facts(doc, "tests")
    base = coverage(doc["coverage"])
    agent, cells = comparison(saved["definitions"], doc["definitions"])
    require(reference == marginal(cells, 0) and histogram(saved["counts"], RESULTS) == marginal(cells, 1)
            and saved["equal_outcomes"] is (agent["different"] == 0), "independent results")
    agent.update(history(saved["history"], agent, cells))
    agent["matrix"] = {ref: {result: cells[ref, result] for result in RESULTS} for ref in RESULTS}
    agent["coverage"] = coverage(saved["coverage"])
    records = registry(fresh, base)
    require(agent["coverage"]["objects"] == base["objects"]
            >= records["literal_objects"] + records["excluded_registry_objects"], "object totals")
    return {"same_facts": {"definitions": definitions, "tests": tests, "coverage": base,
                           "collection_errors": collection_errors(doc["collection_errors"], base)},
            "independent_snapshot": agent, "registry": records}


def add(left, right):
    # Only fixed-shape dictionaries created above are accumulated.
    if isinstance(left, dict):
        return {key: add(left[key], right[key]) for key in left}
    return left + right


def unique(pairs):
    doc = dict(pairs)
    require(len(doc) == len(pairs), "repeated JSON field")
    return doc


def digest(source, field):
    value = source[field + "_sha256"]
    require(re.fullmatch("[a-f0-9]{64}", value), "input fingerprint")
    return value


def summarize(folder):
    systems = {}
    archives, rules, facts, references = set(), {}, {}, set()
    snapshots, inventories, registry_inputs = set(), set(), set()
    for system in ("windows7", "windows10"):
        parts = []
        for index in (1, 2):
            name = f"{system}-part{index}.json"
            try:
                doc = json.loads((folder / name).read_bytes(), object_pairs_hook=unique)
                item = part(doc, index, system)
                saved, fresh = doc["independent_snapshot"], doc["registry_comparison"]
                archives.add(digest(saved["history"], "archive"))
                references.add(digest(doc, "reference"))
                require(facts.setdefault(digest(doc, "facts"), system) == system, "shared facts across systems")
                key = (digest(saved, "snapshot"), digest(saved, "inventory"), digest(fresh, "snapshot"))
                if index == 1:
                    first = key
                    snapshots.add(key[0])
                    inventories.add(key[1])
                    registry_inputs.add(key[2])
                else:
                    require(first == key, "mixed snapshots")
                # Rules determine which registry addresses are literal, even if a view was not collected.
                profile = (digest(doc, "rules"), doc["definitions"], doc["tests"],
                           item["same_facts"]["coverage"]["objects"],
                           fresh["literal_objects"], fresh["excluded_registry_objects"])
                require(rules.setdefault(index, profile) == profile, "mixed profiles")
                parts.append(item)
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                raise ValueError(f"Invalid report {name}") from exc
        systems[system] = add(*parts)
    require(len(references) == 4, "reused archive reports")
    require(len(archives) == 1 and rules[1][0] != rules[2][0], "catalog edition")
    require(len(snapshots | registry_inputs) == 4 and len(inventories) == 2, "reused snapshots")
    return {"schema": "auditledger.replay-summary/1", "same_state_proven": False,
            "by_system": systems, "total": add(*systems.values())}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Directory of four complete replay JSON reports")
    parser.add_argument("--output", required=True, type=Path, help="New public summary file")
    args = parser.parse_args(argv)
    data = summarize(args.input)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
