"""Compare an earlier combined export with an independent replay, one FSTEC part at a time.

Never infer a part from the identifier alone. Legacy exports assigned display
instances in profile order. New exports also retain the original profile and
instance. Only aggregated changes and the digest of the rules archive leave here.
"""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from defusedxml.ElementTree import iterparse

from auditledger import oval, oval_fstec
from auditledger.sources.base import CatalogError


def classes(path):
    # The normal FSTEC importer has already validated all parts. Keep only
    # class and identity and discard each definition before reading the next.
    kind = oval_fstec.DEF
    stack = []
    seen = set()
    for event, node in iterparse(path, ("start", "end"), forbid_dtd=True):
        if event == "start":
            stack.append(node)
            continue
        if len(stack) == 3 and stack[-2].tag == kind + "definitions" and node.tag == kind + "definition":
            identifier, version = node.get("id"), node.get("version")
            if not oval.POSITIVE.fullmatch(version or "") or identifier in seen:
                raise ValueError("Invalid or repeated historical definition")
            seen.add(identifier)
            yield (identifier, version), node.get("class") or "unclassified"
        if len(stack) == 2 and node.tag == kind + "definitions":
            break
        stack.pop()
        if stack:
            stack[-1].remove(node)


def edition_rows(export, archive, selected):
    evaluation = export.get("evaluation")
    parts = evaluation.get("parts") if isinstance(evaluation, dict) else None
    checksums = export.get("results_sha256")
    if (not isinstance(parts, list) or not 2 <= len(parts) <= oval_fstec.MAX_PARTS
            or not isinstance(checksums, dict) or len(checksums) != len(parts)):
        raise ValueError("Missing combined Windows profile metadata")
    digest = None
    modern = None
    for n, part in enumerate(parts, 1):
        name = f"fstec-windows-part{n}"
        signature = part.get("signature") if isinstance(part, dict) else None
        if (not isinstance(signature, dict) or part.get("profile") != name or signature.get("profile") != name
                or not isinstance(signature.get("source_sha256"), str)
                or not oval_fstec.HASH.fullmatch(signature["source_sha256"])
                or not isinstance(checksums.get(name), str) or not oval_fstec.HASH.fullmatch(checksums[name])
                or checksums[name] != part.get("results_sha256")):
            raise ValueError("Invalid or out-of-order Windows profile metadata")
        has_rules = "rules_sha256" in part
        if (has_rules != ("reassigned_instances" in part) or (modern is not None and modern != has_rules)
                or has_rules and type(part["reassigned_instances"]) is not int):
            raise ValueError("Incomplete or mixed historical profile metadata")
        modern = has_rules
        if digest is not None and digest != signature["source_sha256"]:
            raise ValueError("Original profiles refer to different archives")
        digest = signature["source_sha256"]

    layout, instances = {}, Counter()
    with TemporaryDirectory(prefix="oval-history-") as temporary:
        root = Path(temporary)
        try:
            edition = oval_fstec.import_archive(archive, root, expected_sha256=digest)
        except CatalogError as error:
            raise ValueError("The history archive does not match the original export") from error
        if len(edition["parts"]) != len(parts):
            raise ValueError("Historical profile count differs from the catalogue")
        chosen = [part["part"] for part in edition["parts"] if part["sha256"] == selected]
        if len(chosen) != 1:
            raise ValueError("Replayed rules must identify exactly one part of the original archive")
        for old, source in zip(parts, edition["parts"], strict=True):
            if old.get("rules_sha256", source["sha256"]) != source["sha256"]:
                raise ValueError("Original profile has a different rules digest")
            path = root / "oval-fstec" / digest / (source["profile"] + ".xml")
            found = reassigned = 0
            for identity, label in classes(path):
                instances[identity] += 1
                reassigned += instances[identity] > 1
                layout[(*identity, str(instances[identity]))] = (source["profile"], label)
                found += 1
            if type(source.get("records")) is not int or found != source["records"]:
                raise ValueError("Historical rules count changed during parsing")
            if modern and old["reassigned_instances"] != reassigned:
                raise ValueError("Incorrect reassigned instance count")
    return digest, chosen[0], layout, modern


def stored_rows(export, layout, number, modern):
    name = f"fstec-windows-part{number}"
    results, policies = export.get("results"), export.get("policy_results", [])
    if (not isinstance(results, list) or not isinstance(policies, list)
            or type(export.get("total")) is not int or export["total"] != len(layout)
            or len(results) + len(policies) != len(layout)):
        raise ValueError("Incomplete historical export")
    prior, labels, seen = {}, {}, set()
    for rows, policy in ((results, False), (policies, True)):
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("result"), str) or row["result"] not in oval.RESULT_LABELS:
                raise ValueError("Unknown historical result")
            display = row.get("id"), row.get("version"), row.get("instance", "1")
            if not all(isinstance(x, str) for x in display) or display not in layout or display in seen:
                raise ValueError("Unexpected or duplicate historical identity")
            seen.add(display)
            profile, label = layout[display]
            # Older exports can omit the class. Check explicit values before
            # mapping nonstandard classes to a safe aggregate label.
            if row.get("class", label) != label or (label in oval.POLICY_CLASSES) != policy:
                raise ValueError("Inconsistent historical result class or section")
            origin = "source_profile" in row or "source_instance" in row
            if (origin != modern
                    or modern and (row.get("source_profile") != profile or row.get("source_instance") != "1")):
                raise ValueError("Inconsistent historical profile, origin or instance")
            if profile == name:
                key = (*display[:2], "1")
                prior[key] = row["result"]
                labels[key] = label if label in (
                    "vulnerability", "inventory", "compliance", "patch", "miscellaneous"
                ) else "other"
    return prior, labels


def compare(export, archive, rules_sha256, reference, current):
    """This format has one original instance per definition in each profile."""
    if not isinstance(export, dict):
        raise ValueError("History requires stored Windows OVAL outcomes")
    digest, number, layout, modern = edition_rows(export, archive, rules_sha256)
    previous, labels = stored_rows(export, layout, number, modern)
    if not previous or previous.keys() != reference.keys() or previous.keys() != current.keys():
        raise ValueError("History requires identical sets of definition identities")
    changes, opposite = Counter(), Counter()
    fixed = regressed = before_different = after_different = 0
    for key, before in previous.items():
        expected, now = reference[key], current[key]
        before_different += before != expected
        after_different += now != expected
        fixed += before != expected and now == expected
        regressed += before == expected and now != expected
        if before != now:
            changes[expected, before, now] += 1
        if {now, expected} == {"true", "false"}:
            opposite[labels[key], expected, now, now == before] += 1
    return {
        "archive_sha256": digest, "profile_index": number, "rows": len(previous),
        "before_different": before_different, "after_different": after_different,
        "fixed": fixed, "regressed": regressed,
        "opposite": [{"class": label, "reference": expected, "current": now, "unchanged": unchanged,
                      "count": count} for (label, expected, now, unchanged), count in sorted(opposite.items())],
        "changes": [{"reference": expected, "before": before, "current": now, "count": count}
                    for (expected, before, now), count in sorted(changes.items())],
    }
