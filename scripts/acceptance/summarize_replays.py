"""Aggregate four complete Windows replay reports without publishing private identifiers.

Input files use windows{7,10}-part{1,2}.json. The matrix is indexed first by
archive status and then by agent status. A successful export verifies count
consistency only. Differences from the archive are retained, including those
on individual tests. The files do not establish simultaneous collection.
Use --details to retain the profile boundaries, directions and prior matrix
without disclosing example identifiers, timestamps or file fingerprints.
Use --reconcile to check explanations and transitions together in one pass.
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


def matrix(cells):
    return {ref: {result: cells[ref, result] for result in RESULTS} for ref in RESULTS}


def difference_categories(cells):
    """Partition every off-diagonal cell once, even when neither answer is Boolean."""
    boolean = ("true", "false")
    categories = dict.fromkeys(("opposite_boolean", "boolean_to_unknown", "boolean_to_not_evaluated",
                                "boolean_to_error", "boolean_to_not_applicable",
                                "inconclusive_to_boolean", "different_inconclusive"), 0)
    for (ref, now), n in cells.items():
        if ref == now:
            continue
        if ref in boolean:
            key = "opposite_boolean" if now in boolean else "boolean_to_" + now.replace(" ", "_")
        else:
            key = "inconclusive_to_boolean" if now in boolean else "different_inconclusive"
        categories[key] += n
    return categories


# Keep the public count-only verifier usable with Python's standard library.
# Match the archive reader's test ID and positive version/instance formats.
TEST_ID = re.compile(r"oval:[a-zA-Z0-9._-]{1,110}:tst:[1-9][0-9]{0,17}")
POSITIVE = re.compile(r"[1-9][0-9]{0,17}")


def difference_reasons(source, different, cells):
    """Check the bounded sample but publish only allowlisted aggregate counts."""
    reasons = histogram(source["totals"], ("all_on_existing_files", "unclassified"))
    require(sum(reasons.values()) == different and reasons["all_on_existing_files"] <= cells["false", "true"],
            "test reasons")
    examples = source["examples"]
    require(isinstance(examples, list) and len(examples) == min(25, different), "test examples")
    seen, pairs, codes = set(), Counter(), Counter()
    for row in examples:
        require(isinstance(row, dict), "test example")
        key = tuple(row.get(k) for k in ("id", "version", "instance"))
        require(all(isinstance(value, str) for value in key) and TEST_ID.fullmatch(key[0])
                and POSITIVE.fullmatch(key[1]) and POSITIVE.fullmatch(key[2]) and key not in seen,
                "duplicate or invalid test example")
        seen.add(key)
        ref, now = row["reference"], row["python"]
        require(ref != now == row["rust"] and cells[ref, now] > 0, "example transition")
        pairs[ref, now] += 1
        evidence = row["evidence"]
        code = "unclassified"
        if evidence is not None:
            require(isinstance(evidence, dict) and evidence.get("code") == "all_on_existing_files"
                    and (ref, now) == ("false", "true")
                    and count(evidence.get("existing_passed")) > 0
                    and count(evidence.get("absent_reported_false")) > 0, "mixed file evidence")
            code = evidence["code"]
        codes[code] += 1
    # Beyond the 25 displayed examples, only remaining false -> true rows
    # can still account for any unrepresented all_on_existing_files cases.
    require(pairs <= cells and codes <= Counter(reasons)
            and reasons["all_on_existing_files"] - codes["all_on_existing_files"]
            <= cells["false", "true"] - pairs["false", "true"], "example totals")
    return reasons


def same_facts(doc, kind, *, details=False):
    # Only publish a single common figure when both engines agree on every input row.
    size = count(doc[kind])
    counts, cells = comparison(doc["comparisons"]["reference_rust"][kind], size)
    require((counts, cells) == comparison(doc["comparisons"]["reference_python"][kind], size), kind)
    engines, _ = comparison(doc["comparisons"]["python_rust"][kind], size)
    require(engines["matched"] == size and engines["matched_by_result"] == marginal(cells, 1), "engine agreement")
    require(doc["exact"][kind] is (counts["different"] == 0), "exact")
    if details:
        counts.update(matrix=matrix(cells), difference_categories=difference_categories(cells))
        if kind == "tests":
            counts["difference_reasons"] = difference_reasons(doc["test_differences"], counts["different"], cells)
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


def history(source, data, cells, *, details=False):
    stats = select(source, "rows", "before_different", "after_different", "fixed", "regressed")
    changed = Counter()
    before = cells.copy()
    fixed = regressed = 0
    for (ref, old, new), n in groups(source["changes"], "reference", "before", "current"):
        require(old in RESULTS and old != new, "history status")
        changed[ref, new] += n
        before[ref, new] -= n
        before[ref, old] += n
        if new == ref:
            fixed += n
        if old == ref:
            regressed += n
    require(changed <= cells and stats["rows"] == data["rows"] and stats["after_different"] == data["different"]
            and stats["fixed"] == fixed and stats["regressed"] == regressed
            and stats["before_different"] == data["different"] + fixed - regressed, "history")
    opposite = Counter()
    classes = dict.fromkeys(CLASSES, 0)
    directions = {name: dict.fromkeys(CLASSES, 0) for name in ("true_to_false", "false_to_true")}
    for (ref, new, unchanged, kind), n in groups(source["opposite"], "reference", "current", "unchanged", "class"):
        require({ref, new} == {"true", "false"} and type(unchanged) is bool and kind in classes, "opposite group")
        opposite[ref, new, unchanged] += n
        classes[kind] += n
        directions[f"{ref}_to_{new}"][kind] += n
    for ref, new in (("true", "false"), ("false", "true")):
        require(opposite[ref, new, False] == changed[ref, new]
                and opposite[ref, new, True] == cells[ref, new] - changed[ref, new], "opposite count")
    if details:
        stats.update(before_matrix=matrix(before), opposite_by_direction=directions,
                     difference_categories=difference_categories(cells))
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


def part(doc, index, system, *, details=False):
    require(doc["schema"] == "auditledger.oval-replay/1" and doc["same_rule_content"] is True
            and doc["same_fact_content"] is True and doc["report_round_trip"]["python"] is True
            and doc["report_round_trip"]["rust"] is True, "same inputs and XML round trips")
    saved, fresh = doc["independent_snapshot"], doc["registry_comparison"]
    for source in (saved, fresh):
        require(source["summary_system"] == system and source["host_version_architecture_match"] is True
                and source["same_state_proven"] is False, "system")
    require(count(saved["history"]["profile_index"]) == index, "profile order")
    if details:
        require(doc["comparisons"].keys() == {"reference_python", "reference_rust", "python_rust"}
                and all(pair.keys() == {"definitions", "tests"} for pair in doc["comparisons"].values()),
                "comparison groups")
    definitions, reference = same_facts(doc, "definitions", details=details)
    tests, _ = same_facts(doc, "tests", details=details)
    base = coverage(doc["coverage"])
    agent, cells = comparison(saved["definitions"], doc["definitions"])
    require(reference == marginal(cells, 0) and histogram(saved["counts"], RESULTS) == marginal(cells, 1)
            and saved["equal_outcomes"] is (agent["different"] == 0), "independent results")
    agent.update(history(saved["history"], agent, cells, details=details))
    agent["matrix"] = matrix(cells)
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



def _unknown_usage(row, counts):
    """Each traced row uses distinct tests. The open bucket has no fixed upper bound."""
    tests, peak = row["distinct_unknown_tests"], row["most_reused_test_rows"]
    objects, object_peak = row["distinct_referenced_objects"], row["most_reused_object_rows"]
    exact = sum(i * counts.get(str(i), 0) for i in range(1, 5))
    many = counts.get("5+", 0)
    minimum, maximum = exact + 5 * many, exact + tests * many
    require(all(int(label.rstrip("+")) <= tests for label in counts if label != "untraced")
            and tests + peak - 1 <= maximum and minimum <= tests * peak, "unknown test occurrences")
    # Tests can share one object or have no object. A row counts each object at most once.
    require(objects + object_peak - 1 <= maximum and object_peak <= (tests - objects + 1) * peak
            and (objects != tests or object_peak == peak), "unknown object occurrences")
    return maximum


def validated_unknown(source, matrix):
    """Check each exclusive partition and bounds on overlapping contributions."""
    from .unknown_evidence import CLASSES, FLAGS, KINDS, REASONS

    require(isinstance(source, dict) and source.keys() == {"true", "false"}, "unknown groups")
    extra = {"mixed", "other", "untraced"}
    domains = {
        "class": CLASSES | {"other"},
        "kind": KINDS | extra,
        "shape": {"direct", "variable", "pattern", "set", "other_operation", "unmapped"} | extra,
        "reason": REASONS | extra,
        "reference_test": set(RESULTS) | extra,
        "reference_flag": FLAGS | extra | {"unmapped"},
        "snapshot_flag": FLAGS | extra | {"unmapped", "missing", "other_version"},
        "unknown_tests": {"1", "2", "3", "4", "5+", "untraced"},
        "reference_support": {"only_unknown", "separate", "overlap", "untraced"},
        "other_branch_kind": KINDS | extra | {"none"},
        "other_branch_status": set(RESULTS) | extra | {"none", "unmapped"},
    }

    def values(obj, labels):
        return {label: n for label, n in sorted(histogram(obj, labels).items()) if n}

    verified = {}
    for ref in ("true", "false"):
        group = source[ref]
        row = select(group, "rows", "traced", "untraced", "distinct_unknown_tests", "most_reused_test_rows",
                     "distinct_referenced_objects", "most_reused_object_rows")
        n, traced = row["rows"], row["traced"]
        require(n == matrix[ref]["unknown"] == traced + row["untraced"], "unknown rows")
        require(row["distinct_referenced_objects"] <= row["distinct_unknown_tests"]
                and row["most_reused_test_rows"] <= traced and row["most_reused_object_rows"] <= traced
                and bool(row["distinct_unknown_tests"]) == bool(row["most_reused_test_rows"]) == bool(traced)
                and bool(row["distinct_referenced_objects"]) == bool(row["most_reused_object_rows"]),
                "unknown reuse")
        by = {key: values(group["by"][key], labels) for key, labels in domains.items()}
        require(all(sum(counts.values()) == n for counts in by.values()), "unknown categories")
        for field in ("reason", "kind", "shape", "unknown_tests", "reference_test", "snapshot_flag"):
            require(by[field].get("untraced", 0) == row["untraced"], "untraced rows")
        maximum = _unknown_usage(row, by["unknown_tests"])
        support = by["reference_support"]
        require(support.get("untraced", 0) >= row["untraced"]
                and all(by[field].get("untraced", 0) == support.get("untraced", 0)
                        and by[field].get("none", 0) == support.get("only_unknown", 0)
                        for field in ("other_branch_kind", "other_branch_status")), "reference support")
        overlaps = {}
        for key in ("kind", "reason", "shape", "reference_test", "reference_flag", "snapshot_flag"):
            flag = key.endswith("_flag")
            allowed = domains[key] if flag else domains[key] - {"mixed", "untraced"}
            counts = values(group["involves"].get(key, {}), allowed)
            exclusive = Counter(by[key])
            # A traced row may itself lack a reference flag. Remove only wholly untraced rows.
            exclusive["untraced"] -= row["untraced"]
            mixed = exclusive.pop("mixed", 0)
            # Multiple instances of one object may already have a mixed flag.
            if not flag:
                require(mixed <= traced - by["unknown_tests"].get("1", 0), "mixed contributors")
            require(exclusive["untraced"] >= 0 and traced + (0 if flag else mixed) <= sum(counts.values()) <= maximum
                    and all(exclusive[label] <= counts.get(label, 0) <= exclusive[label] + mixed
                            for label in domains[key]), "contributor counts")
            # A test has one label per field within a profile. Each distinct
            # label needs its own tests, each contributing to at most peak rows.
            if traced:
                peak = row["most_reused_test_rows"]
                minimum_tests = sum((n + peak - 1) // peak for n in counts.values())
                require(minimum_tests <= row["distinct_unknown_tests"], "contributor reuse")
            overlaps[key] = counts
        cmp_counts = values(group["comparison_by_kind"], domains["kind"] - {"untraced"})
        comparisons = overlaps["reason"].get("comparison", 0)
        require(sum(cmp_counts.values()) == comparisons
                and cmp_counts.get("mixed", 0) <= by["kind"].get("mixed", 0)
                and all(by["kind"].get(kind, 0) - (traced - comparisons) <= cmp_counts.get(kind, 0)
                        <= overlaps["kind"].get(kind, 0) for kind in domains["kind"] - {"mixed", "untraced"}),
                "comparisons")
        verified[ref] = {**row, "by": by, "involves": overlaps, "comparison_by_kind": cmp_counts}
    return verified


LATER_BUCKETS = ("all", "some", "none", "untraced")


def validated_later_registry(source, group):
    """Check only address coverage. An observation at a later date cannot change a verdict."""
    require(isinstance(source, dict) and source.keys() == set(LATER_BUCKETS), "later registry categories")
    buckets = select(source, *LATER_BUCKETS)
    require(sum(buckets.values()) == group["rows"] and buckets["untraced"] == group["untraced"],
            "later registry rows")
    require(buckets["all"] <= group["by"]["kind"].get("registry", 0)
            and buckets["all"] + buckets["some"] <= group["involves"]["kind"].get("registry", 0)
            and buckets["some"] <= group["traced"] - group["by"]["unknown_tests"].get("1", 0),
            "later registry test coverage")
    return buckets


def unknown_summary(profiles, *, later_registry=False):
    def reduce_rows(groups):
        summary = {k: sum(g[k] for g in groups) for k in ("rows", "traced", "untraced")}
        for section in ("by", "involves"):
            summary[section] = {field: dict(sorted(sum((Counter(g[section][field]) for g in groups),
                                                        Counter()).items())) for field in groups[0][section]}
        if later_registry:
            summary["later_registry_coverage"] = {
                k: sum(g["later_registry_coverage"][k] for g in groups) for k in LATER_BUCKETS
            }
        return summary

    schema = "auditledger.unknown-evidence/2" if later_registry else "auditledger.unknown-evidence/1"
    return {"schema": schema, "same_state_proven": False,
            "by_profile": profiles,
            "by_reference": {label: reduce_rows([p[label] for p in profiles.values()])
                             for label in ("true", "false")},
            "total": reduce_rows([g for profile in profiles.values() for g in profile.values()])}


def reconcile_part(item, evidence):
    """Keep the original verdicts. A file explanation is still a discrepancy."""
    from .unknown_evidence import REASONS

    same = item["same_facts"]
    outcomes = {kind: select(same[kind], "rows", "matched", "matched_boolean", "different")
                for kind in ("definitions", "tests")}
    outcomes["tests"].update(same["tests"]["difference_reasons"])
    current = item["independent_snapshot"]
    cells = current["matrix"]
    groups = validated_unknown(evidence, cells)
    counts = select(current, "rows", "matched", "matched_boolean", "different")
    counts.update(current["difference_categories"])
    counts["opposite_by_direction"] = current["opposite_by_direction"]
    for ref, group in groups.items():
        counts["reference_" + ref] = {
            "rows": sum(cells[ref].values()), **cells[ref],
            "unknown_by_class": histogram(group["by"]["class"], CLASSES),
        }
    counts["unknown_total"] = sum(row["unknown"] for row in cells.values())
    counts["unknown_shared"] = cells["unknown"]["unknown"]
    counts["other_to_unknown"] = sum(cells[k]["unknown"] for k in ("error", "not evaluated", "not applicable"))
    reasons = Counter()
    for group in groups.values():
        reasons.update(group["by"]["reason"])
    counts["unknown_by_reason"] = histogram(reasons, sorted(REASONS | {"mixed", "other", "untraced"}))
    require(sum(reasons.values()) == counts["boolean_to_unknown"]
            == counts["unknown_total"] - counts["unknown_shared"] - counts["other_to_unknown"],
            "unknown reconciliation")
    return {"same_facts": outcomes, "independent_snapshot": counts}


def summarize(folder, *, unknown=False, later_registry=False, details=False, reconcile=False):
    require(not later_registry or unknown, "later registry requires unknown outcomes")
    require(sum((details, unknown, reconcile)) <= 1, "choose one summary mode")
    if details or reconcile or unknown:
        names = {f"windows{system}-part{index}.json" for system in (7, 10) for index in (1, 2)}
        require({p.name for p in folder.iterdir()
                 if re.fullmatch(r"windows(?:7|10)-part[0-9]+\.json", p.name, re.I)} == names, "profile set")
    systems, profiles = {}, {}
    archives, rules, facts, references = set(), {}, {}, set()
    snapshots, inventories, registry_inputs = set(), set(), set()
    for system in ("windows7", "windows10"):
        parts = []
        for index in (1, 2):
            name = f"{system}-part{index}.json"
            try:
                doc = json.loads((folder / name).read_bytes(), object_pairs_hook=unique)
                item = part(doc, index, system, details=details or reconcile)
                object_count = item["same_facts"]["coverage"]["objects"]
                saved, fresh = doc["independent_snapshot"], doc["registry_comparison"]
                if reconcile:
                    item = reconcile_part(item, saved["unknown_evidence"])
                if details or reconcile:
                    profiles[name[:-5]] = item
                if unknown:
                    groups = validated_unknown(saved["unknown_evidence"], item["independent_snapshot"]["matrix"])
                    if later_registry:
                        later = doc["later_registry_coverage"]
                        require(isinstance(later, dict) and later.keys() == groups.keys(), "later registry results")
                        for label, group in groups.items():
                            group["later_registry_coverage"] = validated_later_registry(later[label], group)
                    profiles[name[:-5]] = groups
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
                           object_count,
                           fresh["literal_objects"], fresh["excluded_registry_objects"])
                require(rules.setdefault(index, profile) == profile, "mixed profiles")
                parts.append(item)
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                raise ValueError(f"Invalid report {name}") from exc
        systems[system] = add(*parts)
    require(len(references) == 4, "reused archive reports")
    require(len(archives) == 1 and rules[1][0] != rules[2][0], "catalog edition")
    require(len(snapshots | registry_inputs) == 4 and len(inventories) == 2, "reused snapshots")
    if unknown:
        return unknown_summary(profiles, later_registry=later_registry)
    if details or reconcile:
        schema = "auditledger.replay-reconciliation/1" if reconcile else "auditledger.replay-details/1"
        return {"schema": schema, "same_state_proven": False,
                "by_profile": profiles, "by_system": systems, "total": add(*systems.values())}
    return {"schema": "auditledger.replay-summary/1", "same_state_proven": False,
            "by_system": systems, "total": add(*systems.values())}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Directory of four complete replay JSON reports")
    parser.add_argument("--output", required=True, type=Path, help="New public summary file")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--unknown", action="store_true",
                      help="Summarize evidence behind unknown outcomes using the full test index")
    mode.add_argument("--details", action="store_true",
                      help="Keep all four profile matrices, change directions and previous counts")
    mode.add_argument("--reconcile", action="store_true",
                      help="Validate the original result matrix and unknown explanations from the same four reports")
    parser.add_argument("--with-later-registry", action="store_true",
                        help="With --unknown, add coverage of unresolved tests by later registry observations")
    args = parser.parse_args(argv)
    if args.with_later_registry and not args.unknown:
        parser.error("--with-later-registry requires --unknown")
    data = summarize(args.input, unknown=args.unknown, later_registry=args.with_later_registry,
                     details=args.details, reconcile=args.reconcile)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
