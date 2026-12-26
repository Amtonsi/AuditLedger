"""Summarize the missing evidence in already recorded OVAL outcomes.

This is a read-only join, after evaluation. It never constructs a fact, maps
unknown to false or uses the external result to change a local decision.
Only counts and closed vocabularies leave the join.
"""
from collections import Counter, defaultdict

from auditledger import oval, oval_altex

D, S = (f"{{{oval.NS[name]}}}" for name in "ds")
KINDS = frozenset(("registry", "file", "variable", "service", "textfilecontent54", "xmlfilecontent",
                   "environmentvariable58", "wmi57", "wmi", "cmdlet", "process58", "family", "system_info"))
REASONS = frozenset(("object_missing", "comparison", "collection", "test_missing", "state_missing",
                     "variable", "item_missing", "no_items", "state", "missing_item"))
FLAGS = frozenset(("complete", "incomplete", "does not exist", "error", "not collected", "not applicable"))
CLASSES = frozenset(("vulnerability", "inventory", "compliance", "patch", "miscellaneous"))


def _known(value, domain):
    return value if value in domain else "other"


def _indexed(rules, section):
    entries = {}
    container = rules.find(D + section)
    if container is None:
        return entries
    for node in container:
        identifier = node.get("id")
        if not identifier or identifier in entries:
            raise ValueError("Missing or duplicate diagnostic identity")
        entries[identifier] = node
    return entries


def _single(labels):
    if not labels:
        return "untraced"
    if len(labels) > 1:
        return "mixed"
    return next(iter(labels))


class DecisionPaths:
    """Trace the recorded decision through nested groups and extensions.

    Retain all supporting alternatives, without claiming a unique cause.
    Unknown children behind a decisive Boolean group never propagate.
    """

    def __init__(self, rules, tests):
        self.definitions = _indexed(rules, "definitions")
        self.tests = tests
        self.cache = {}
        self.visiting = set()
        self.values = {}

    def definition(self, identifier, depth=0):
        # None marks an incomplete diagnostic path. A recorded "not evaluated"
        # can be combined with "unknown", so it cannot stand in for a missing path.
        if identifier in self.visiting or depth >= 48:
            return None, frozenset()
        if identifier in self.cache:
            return self.cache[identifier]
        node = self.definitions.get(identifier)
        if node is None:
            return None, frozenset()
        roots = node.findall(D + "criteria")
        if len(roots) != 1 or any(n.get("applicability_check") in ("true", "1") for n in roots[0].iter()):
            return None, frozenset()
        self.visiting.add(identifier)
        try:
            result = self._walk(roots[0], depth + 1)
        finally:
            self.visiting.remove(identifier)
        self.cache[identifier] = result
        return result

    def _walk(self, node, depth):
        if (depth >= 48 or node.get("variable_instance", "1") != "1"
                or node.get("negate", "false") not in ("true", "false", "0", "1")):
            return None, frozenset()
        leaves = frozenset()
        if node.tag == D + "criterion":
            ref = node.get("test_ref")
            if ref not in self.tests:
                # A truncated trace is not proof about the missing test.
                return None, leaves
            status = self.tests[ref][0]
            leaves = frozenset((ref,))
        elif node.tag == D + "extend_definition":
            status, leaves = self.definition(node.get("definition_ref"), depth + 1)
        elif node.tag == D + "criteria":
            parts = [self._walk(child, depth + 1) for child in node]
            if any(result is None for result, _ in parts):
                return None, leaves
            op = node.get("operator", "AND")
            if not parts or op not in ("AND", "OR", "ONE", "XOR"):
                return None, leaves
            status = oval_altex.join_outcomes([p[0] for p in parts], op)
            if status == "unknown" or op in ("OR", "AND"):
                leaves = frozenset().union(*(ids for value, ids in parts if value == status))
            elif status in ("true", "false"):
                # ONE and XOR can depend on both the true and false operands.
                leaves = frozenset().union(*(ids for value, ids in parts if value in ("true", "false")))
        else:
            return None, leaves
        if status is None:
            return None, frozenset()
        status = oval_altex.negate(status, node.get("negate", "false"))
        self.values[node] = status
        return status, leaves if status in ("unknown", "true", "false") else frozenset()


def _changed_support(node, reference, current, memo, depth=0):
    """Prune a whole branch when its result already agrees on the two sides."""
    if node in memo:
        return memo[node]
    if depth >= 48:
        return frozenset()
    answer = reference.values.get(node)
    if answer == current.values.get(node) or answer not in ("true", "false"):
        return frozenset()
    if node.tag == D + "criterion":
        return frozenset((node.get("test_ref"),))
    if node.tag == D + "extend_definition":
        target = reference.definitions.get(node.get("definition_ref"))
        children = target.findall(D + "criteria") if target is not None else ()
    else:
        op = node.get("operator", "AND")
        before_negation = oval_altex.negate(answer, node.get("negate", "false"))
        children = [part for part in node if op in ("ONE", "XOR")
                    or reference.values.get(part) == before_negation]
    found = frozenset().union(*(_changed_support(part, reference, current, memo, depth + 1)
                                for part in children))
    memo[node] = found
    return found


def _shape(node):
    if node is None:
        return "unmapped"
    if node.find(D + "set") is not None:
        return "set"
    if any(n.get("var_ref") for n in node.iter()):
        return "variable"
    if any(n.get("operation") == "pattern match" for n in node.iter()):
        return "pattern"
    if any(n.get("operation", "equals") != "equals" for n in node.iter()):
        return "other_operation"
    return "direct"


def _grouped(counter):
    """An exclusive category or mixed for each row. No identifiers or raw strings."""
    return dict(sorted(counter.items()))


def _flags(facts):
    states = defaultdict(set)
    if facts is not None:
        for node in facts.findall(f"{S}collected_objects/{S}object"):
            states[node.get("id"), node.get("version")].add(_known(node.get("flag"), FLAGS))
    return states


def later_registry_coverage(rules, path_counts, inventory):
    """Count address coverage only, after replay. A later value cannot resolve an earlier result."""
    from .registry_evidence import architecture, index_views, literal_address

    result = {prior: dict.fromkeys(("all", "some", "none", "untraced"), 0) for prior in ("true", "false")}
    arch = architecture(inventory.get("architecture"))
    if arch is None:
        raise ValueError("Missing or unknown registry architecture")
    native = "32_bit" if arch == "x86" else "64_bit"
    tests, objects = _indexed(rules, "tests"), _indexed(rules, "objects")
    views = index_views(inventory["registry_facts"])
    covered = set()
    for tid in {tid for _, refs in path_counts for tid in refs}:
        test = tests.get(tid)
        if test is None or test.tag != oval_altex.WIN_DEF + "registry_test":
            continue
        links = [child for child in test if child.tag == oval_altex.WIN_DEF + "object" or "object_ref" in child.attrib]
        if len(links) != 1 or links[0].tag != oval_altex.WIN_DEF + "object":
            continue
        obj = objects.get(links[0].get("object_ref"))
        if obj is None or obj.tag != oval_altex.WIN_DEF + "registry_object":
            continue
        address = literal_address(obj, native)
        observation = views.get(address) if address is not None else None
        if observation and observation.get("status") in ("complete", "absent"):
            covered.add(tid)
    for (prior, refs), rows in path_counts.items():
        if not refs:
            bucket = "untraced"
        elif refs <= covered:
            bucket = "all"
        else:
            bucket = "none" if refs.isdisjoint(covered) else "some"
        result[prior][bucket] += rows
    return result


def diagnostic_rows(rules, reference_facts, reference_tests, archived, current, trace, object_flags=None,
                    *, path_counts=None):
    """Compare independently recorded results keyed by ID, version, instance.

    The optional in-memory counter retains only sets of contributing test references
    and their multiplicities for a subsequent join. Never serialize it.
    """
    if archived.keys() != current.keys():
        raise ValueError("Diagnostic inputs have different definition sets")
    if not isinstance(trace, dict) or not all(status in oval.RESULT_LABELS for statuses in (archived, current)
                                              for status in statuses.values()):
        raise ValueError("Invalid outcome set for diagnostics")
    for item in trace.values():
        if (not isinstance(item, (tuple, list)) or len(item) != 2 or not all(isinstance(x, str) for x in item)
                or item[0] not in oval.RESULT_LABELS):
            raise ValueError("Invalid diagnostic trace")
    tests, objects = _indexed(rules, "tests"), _indexed(rules, "objects")
    paths = DecisionPaths(rules, {tid: result for tid, result in trace.items() if tid in tests})
    flags = _flags(reference_facts)
    observed = defaultdict(set)
    seen = set()
    for oid, version, label in object_flags or ():
        if not oid or not version or label not in FLAGS:
            raise ValueError("Invalid observation in diagnostic index")
        observed[oid, version].add(label)
        seen.add(oid)
    labels, baseline, test_objects = {}, {}, {}
    for tid, test in tests.items():
        refs = [n.get("object_ref") for n in test if n.get("object_ref")]
        ref = refs[0] if len(refs) == 1 else None
        obj = objects.get(ref)
        if obj is not None:
            test_objects[tid] = (ref, obj.get("version"))
        kind = _known(test.tag.rsplit("}", 1)[-1].removesuffix("_test"), KINDS)
        state = _single(flags.get((ref, obj.get("version")), set())) if obj is not None else "unmapped"
        expected = reference_tests.get((tid, test.get("version"), "1"), "unmapped")
        if expected in oval.RESULT_LABELS:
            baseline[tid] = (expected, None)
        local = "unmapped"
        if obj is not None and object_flags is not None:
            aligned = observed.get((ref, obj.get("version")))
            local = _single(aligned) if aligned else ("other_version" if ref in seen else "missing")
        labels[tid] = {"kind": kind, "shape": _shape(obj), "snapshot_flag": local,
                       "reference_test": _known(expected, oval.RESULT_LABELS),
                       "reference_flag": state}
    reference_paths = DecisionPaths(rules, baseline)
    changed_branches = {}
    results = {}
    for prior in ("true", "false"):
        counters = {k: Counter() for k in ("class", "reason", "kind", "shape", "reference_test",
                                          "reference_flag", "snapshot_flag", "unknown_tests",
                                          "reference_support", "other_branch_kind", "other_branch_status")}
        affected = defaultdict(Counter)
        usage, object_usage, comparisons = Counter(), Counter(), Counter()
        traced = total = 0
        for key, status in current.items():
            if status != "unknown" or archived[key] != prior:
                continue
            total += 1
            identifier, version, instance = key
            node = paths.definitions.get(identifier)
            if node is None or node.get("version") != version:
                raise ValueError("Unknown definition identity or version in diagnostic input")
            counters["class"][_known(node.get("class"), CLASSES)] += 1
            verdict, ids = paths.definition(identifier) if instance == "1" else (None, ())
            if verdict != status or not all(t in labels for t in ids):
                ids = frozenset()
            if path_counts is not None:
                path_counts[prior, ids] += 1
            if not ids:
                for field in counters:
                    if field != "class":
                        counters[field]["untraced"] += 1
                continue
            traced += 1
            usage.update(ids)
            object_usage.update({test_objects[t] for t in ids if t in test_objects})
            if any(trace[t][1] == "comparison" for t in ids):
                comparisons[_single({labels[t]["kind"] for t in ids if trace[t][1] == "comparison"})] += 1
            former, _ = reference_paths.definition(identifier)
            supports = (_changed_support(node.find(D + "criteria"), reference_paths, paths, changed_branches)
                        if former == prior else frozenset())
            other = supports - ids
            if not supports:
                support = "untraced"
            elif not other:
                support = "only_unknown"
            else:
                support = "separate" if not supports & ids else "overlap"
            counters["reference_support"][support] += 1
            counters["other_branch_kind"][_single({labels[t]["kind"] for t in other})
                                           if other else ("untraced" if support == "untraced" else "none")] += 1
            counters["other_branch_status"][_single({trace[t][0] if t in trace else "unmapped" for t in other})
                                             if other else ("untraced" if support == "untraced" else "none")] += 1
            counters["unknown_tests"][str(len(ids)) if len(ids) < 5 else "5+"] += 1
            row = {"reason": {_known(trace[t][1], REASONS) for t in ids}}
            for field in ("kind", "shape", "reference_test", "reference_flag", "snapshot_flag"):
                row[field] = {labels[t][field] for t in ids}
            for field, choices in row.items():
                counters[field][_single(choices)] += 1
                affected[field].update(choices)
        if any(c.total() != total for c in counters.values()):
            raise ValueError("Incomplete diagnostic counts")
        results[prior] = {"rows": total, "traced": traced, "untraced": total - traced,
                          "distinct_unknown_tests": len(usage),
                          "distinct_referenced_objects": len(object_usage),
                          "most_reused_object_rows": max(object_usage.values(), default=0),
                          "comparison_by_kind": _grouped(comparisons),
                          "most_reused_test_rows": max(usage.values(), default=0),
                          "by": {field: _grouped(c) for field, c in counters.items()},
                          "involves": {field: _grouped(c) for field, c in sorted(affected.items())}}
    return results
