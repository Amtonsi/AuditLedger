"""Compare the software rows and updates of two raw Windows inventories.

The first input is an offline Windows agent snapshot. The second is an existing
windows_inventory.ps1 result. No machine is contacted. Report counts, fixed
status codes and equality flags only, never paths or free-form warnings.
"""
from collections import Counter
import json
from pathlib import Path
import sys

from auditledger import folder_snapshots, managed_inventory, windows_platform
from scripts.acceptance.compare_snapshot_imports import (
    APPLICATION_FIELDS, MSI_WARNING, Parser, SNAPSHOT_LIMIT, SOFTWARE_WARNINGS, UPDATE_WARNINGS,
    application_paths, document, read, require, text, typed,
)


SOURCES = ("registry", "user_registry", "msi", "appx", "services", "files")
STATUSES = ("complete", "partial", "unavailable", "not_applicable", "not_configured")
PUBLIC_WARNINGS = SOFTWARE_WARNINGS | UPDATE_WARNINGS | {MSI_WARNING}
LIMIT_COUNTS = ("errors", "failures_dropped", "access_denied", "files_seen", "directories_seen",
                "binaries_seen", "reparse_skipped")


def validate(source):
    require(isinstance(source, dict) and source["platform"] == "windows")
    require(text(source["host"]) and text(source["build"]) and text(source["release"]))
    require(isinstance(source["software"], list) and isinstance(source["updates"], list))
    require(isinstance(source.get("warnings", []), list)
            and all(isinstance(item, str) and item.strip() for item in source.get("warnings", [])))
    require(all(isinstance(item, str) and item.strip() for item in source["updates"]))
    coverage = source["software_coverage"]
    require(isinstance(coverage, dict) and set(coverage) == set(SOURCES))
    grouped = {key: [] for key in SOURCES}
    for row in source["software"]:
        require(isinstance(row, dict) and row["source"] in SOURCES)
        text(row["name"])
        text(row["reference"])
        grouped[row["source"]].append(row)
    for key, rows in grouped.items():
        entry = coverage[key]
        require(isinstance(entry, dict) and entry["status"] in STATUSES)
        require(type(entry["records"]) is int and entry["records"] == len(rows))
        require(not rows or entry["status"] in ("complete", "partial"))
        require(entry["status"] != "not_configured" or key == "files")
        require(all(type(entry.get(field, 0)) is int and entry.get(field, 0) >= 0 for field in LIMIT_COUNTS))
        require(type(entry.get("limited", False)) is bool)
        require(entry["status"] != "complete" or not (entry.get("errors") or entry.get("limited")))
        if key in ("msi", "appx"):
            require(entry["status"] != "complete" or entry.get("scope") not in ("current-user", "machine/current-user"))
    return grouped


def counts(left, right):
    a, b = Counter(map(typed, left)), Counter(map(typed, right))
    return {"agent": len(left), "agentless": len(right), "equal": (a & b).total(),
            "agent_only": (a - b).total(), "agentless_only": (b - a).total()}


def application_state(source, key):
    if key not in source:
        return "omitted"
    value = source[key]
    if value is None:
        return "null"
    if isinstance(value, dict) and value.get("status") in ("complete", "partial", "unavailable", "error"):
        return value["status"]
    return "empty" if value in ("", [], {}) else "present"


def scope(fields, source):
    return typed({key: source[key] for key in fields if key in source})


def _compare(snapshot, collector):
    top = document(snapshot, SNAPSHOT_LIMIT)
    require(top["platform"] == "windows" and top["format"] == folder_snapshots.COLLECTOR)
    require(top.get("file_walk_only", False) is False)
    a, b = top["inventory"], document(collector, SNAPSHOT_LIMIT)
    left, right = validate(a), validate(b)
    require(a["host"].strip().casefold() == b["host"].strip().casefold())
    platform = windows_platform.from_report(a)
    require(platform is not None and platform == windows_platform.from_report(b))
    inputs = {"agent": a, "agentless": b}
    # Native and PowerShell diagnostics differ. Compare every warning with
    # multiplicity but only publish the fixed collection codes listed above.
    warning_counts = counts(a.get("warnings", []), b.get("warnings", []))
    reported = {side: "warnings" in data for side, data in inputs.items()}
    same_warnings = (reported["agent"] == reported["agentless"]
                     and warning_counts["agent_only"] == warning_counts["agentless_only"] == 0)
    # Two identical overclaims are not proof of a complete observation.
    overstated = {}
    for side, data in inputs.items():
        raw = data["software_coverage"]
        normalized = managed_inventory.windows_coverage(raw, platform)
        managed_inventory._limit_software_coverage(normalized, data["software"], data.get("warnings", []), data)
        overstated[side] = [key for key in SOURCES if raw[key]["status"] == "complete"
                            and normalized[key]["status"] not in ("complete", "not_applicable")]
    consistent = not any(overstated.values())
    flags = {side: set(data.get("warnings", [])) & PUBLIC_WARNINGS
             for side, data in inputs.items()}
    software_flags = [items & SOFTWARE_WARNINGS for items in flags.values()]
    update_flags = [items & UPDATE_WARNINGS for items in flags.values()]
    scope_fields = ("scope", "profiles", "profiles_unloaded", "profiles_offline_read",
                    "capabilities", "roots", "all_local_disks", "directories")
    by_source = {}
    for key in SOURCES:
        x, y = a["software_coverage"][key], b["software_coverage"][key]
        by_source[key] = {
            **counts(left[key], right[key]),
            "agent_status": x["status"], "agentless_status": y["status"],
            "scope_equal": scope(scope_fields, x) == scope(scope_fields, y),
            "limits_equal": (x.get("limited", False) == y.get("limited", False)
                             and all(x.get(field, 0) == y.get(field, 0) for field in LIMIT_COUNTS)),
        }
    # A state change is still a strict difference. Count it separately for diagnosis.
    without_state = [[{k: v for k, v in row.items() if k != "scope"} for row in groups["services"]]
                     for groups in (left, right)]
    states = counts(*without_state)["equal"] - by_source["services"]["equal"]
    total = {key: sum(item[key] for item in by_source.values())
             for key in ("agent", "agentless", "equal", "agent_only", "agentless_only")}
    updates = counts(a["updates"], b["updates"])
    for side, source in inputs.items():
        updates[side + "_status"] = ("unavailable" if "updates_unavailable" in flags[side] else
                                     "partial" if flags[side] & UPDATE_WARNINGS or "update_scope" in source else "complete")
    updates["available"] = all("updates_unavailable" not in items for items in update_flags)
    updates["scope_equal"] = scope(("update_scope",), a) == scope(("update_scope",), b)
    same_rows = total["agent_only"] == total["agentless_only"] == 0
    same_limits = all(x["agent_status"] == x["agentless_status"] and x["scope_equal"] and x["limits_equal"]
                      for x in by_source.values())
    same_updates = (updates["available"] and updates["scope_equal"] and update_flags[0] == update_flags[1]
                    and updates["agent_only"] == updates["agentless_only"] == 0)
    # AppX is inapplicable before Windows 8. An unavailable source is still a gap.
    seen = all(item["agent_status"] in ("partial", "complete")
               or (name == "files" and item["agent_status"] == "not_configured")
               or (name == "appx" and platform.build[:2] < (6, 2) and item["agent_status"] == "not_applicable")
               for name, item in by_source.items())
    software_matches = bool(total["equal"] and seen and same_rows and same_limits and same_updates
                            and software_flags[0] == software_flags[1] and "software_unavailable" not in software_flags[0])
    # Only compare the six typed metadata fields. Raw files are outside this check.
    metadata = {key: ("missing" if key not in b else "extra" if key not in a
                      else "equal" if typed(a[key]) == typed(b[key]) else "different")
                for key in APPLICATION_FIELDS if key in a or key in b}
    metadata_matches = all(value == "equal" for value in metadata.values())
    paths_preserved = {
        side: application_paths(data) == application_paths(managed_inventory._application_facts(data))
        for side, data in inputs.items()
    }
    return {
        "schema": "auditledger.windows-software-comparison/1",
        "sources": by_source, "total": total, "service_state_only": states, "updates": updates,
        "same_limits": same_limits, "same_rows": same_rows, "same_updates": same_updates,
        "overstated_sources": overstated,
        "all_sources_complete": (consistent and not any(items - UPDATE_WARNINGS for items in flags.values())
                                 and all(x["agent_status"] == x["agentless_status"] == "complete"
                                         for x in by_source.values())),
        "same_warnings": same_warnings, "warning_counts": warning_counts, "warnings_reported": reported,
        "collection_warnings": {side: sorted(items) for side, items in flags.items()},
        "application_states": {side: {key: application_state(source, key) for key in APPLICATION_FIELDS}
                               for side, source in inputs.items()},
        "application_metadata": metadata,
        "application_paths_preserved": paths_preserved,
        "software_and_updates_match": software_matches,
        "exact_observations": (software_matches and metadata_matches and same_warnings
                               and consistent and all(paths_preserved.values())),
    }


def compare(snapshot, collector):
    try:
        return _compare(snapshot, collector)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError):
        raise ValueError("Invalid or unrelated Windows inventory inputs") from None


def main(argv=None):
    try:
        parser = Parser(description=__doc__, allow_abbrev=False)
        for name in ("snapshot", "collector", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args(argv)
        summary = compare(read(args.snapshot, SNAPSHOT_LIMIT), read(args.collector, SNAPSHOT_LIMIT))
        with args.output.open("x", encoding="utf-8") as out:
            json.dump(summary, out, indent=2)
            out.write("\n")
        return 0 if summary["exact_observations"] else 1
    except Exception:
        print("Cannot compare Windows inventory inputs or write a new report.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
