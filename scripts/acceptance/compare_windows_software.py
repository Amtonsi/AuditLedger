"""Compare the software rows and updates of two raw Windows inventories.

The first input is an offline Windows agent snapshot. The second is an existing
windows_inventory.ps1 result. No machine is contacted. Report counts only.
"""
from collections import Counter
import json
from pathlib import Path
import sys

from auditledger import folder_snapshots, windows_platform
from scripts.acceptance.compare_snapshot_imports import (
    APPLICATION_FIELDS, Parser, SNAPSHOT_LIMIT, document, read, require, text, typed,
)


SOURCES = ("registry", "user_registry", "msi", "appx", "services", "files")
STATUSES = ("complete", "partial", "unavailable", "not_applicable", "not_configured")


def validate(source):
    require(isinstance(source, dict) and source["platform"] == "windows")
    require(text(source["host"]) and text(source["build"]) and text(source["release"]))
    require(isinstance(source["software"], list) and isinstance(source["updates"], list))
    require(isinstance(source.get("warnings", []), list))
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
        require(type(entry.get("errors", 0)) is int and entry.get("errors", 0) >= 0)
        require(type(entry.get("limited", False)) is bool)
        require(entry["status"] != "complete" or not (entry.get("errors") or entry.get("limited")))
        if key in ("msi", "appx"):
            require(entry["status"] != "complete" or entry.get("scope") not in ("current-user", "machine/current-user"))
    return grouped


def counts(left, right):
    a, b = Counter(map(typed, left)), Counter(map(typed, right))
    return {"agent": len(left), "agentless": len(right), "equal": (a & b).total(),
            "agent_only": (a - b).total(), "agentless_only": (b - a).total()}


def _compare(snapshot, collector):
    top = document(snapshot, SNAPSHOT_LIMIT)
    require(top["platform"] == "windows" and top["format"] == folder_snapshots.COLLECTOR)
    require(top.get("file_walk_only", False) is False)
    a, b = top["inventory"], document(collector, SNAPSHOT_LIMIT)
    left, right = validate(a), validate(b)
    require(a["host"].strip().casefold() == b["host"].strip().casefold())
    platform = windows_platform.from_report(a)
    require(platform is not None and platform == windows_platform.from_report(b))
    by_source = {}
    for key in SOURCES:
        x, y = a["software_coverage"][key], b["software_coverage"][key]
        by_source[key] = {
            **counts(left[key], right[key]),
            "agent_status": x["status"], "agentless_status": y["status"],
            "scope_equal": typed(x.get("scope")) == typed(y.get("scope")),
            "limits_equal": all(x.get(field, default) == y.get(field, default)
                                for field, default in (("errors", 0), ("limited", False))),
        }
    # A state change is still a strict difference. Count it separately for diagnosis.
    without_state = [[{k: v for k, v in row.items() if k != "scope"} for row in groups["services"]]
                     for groups in (left, right)]
    states = counts(*without_state)["equal"] - by_source["services"]["equal"]
    total = {key: sum(item[key] for item in by_source.values())
             for key in ("agent", "agentless", "equal", "agent_only", "agentless_only")}
    updates = counts(a["updates"], b["updates"])
    updates["available"] = all("updates_unavailable" not in source.get("warnings", []) for source in (a, b))
    same_rows = total["agent_only"] == total["agentless_only"] == 0
    same_limits = all(x["agent_status"] == x["agentless_status"] and x["scope_equal"] and x["limits_equal"]
                      for x in by_source.values())
    same_updates = updates["available"] and updates["agent_only"] == updates["agentless_only"] == 0
    seen = all(item["agent_status"] in ("partial", "complete") for name, item in by_source.items()
               if name != "files" or item["agent_status"] != "not_configured")
    software_matches = bool(total["equal"] and seen and same_rows and same_limits and same_updates)
    # Only compare the six typed metadata fields. Raw files are outside this check.
    metadata = {key: ("missing" if key not in b else "extra" if key not in a
                      else "equal" if typed(a[key]) == typed(b[key]) else "different")
                for key in APPLICATION_FIELDS if key in a or key in b}
    metadata_matches = all(value == "equal" for value in metadata.values())
    return {
        "schema": "auditledger.windows-software-comparison/1",
        "sources": by_source, "total": total, "service_state_only": states, "updates": updates,
        "same_limits": same_limits, "same_rows": same_rows, "same_updates": same_updates,
        "all_sources_complete": all(x["agent_status"] == x["agentless_status"] == "complete"
                                    for x in by_source.values()),
        "application_metadata": metadata,
        "software_and_updates_match": software_matches,
        "exact_observations": software_matches and metadata_matches,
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
