"""Compare the software rows and updates of two raw Windows inventories.

The first input is an offline Windows agent snapshot. The second is an existing
windows_inventory.ps1 result. No machine is contacted. Report counts, fixed
status codes and equality flags only, never paths or free-form warnings.
Use --require-inventory to require complete, simultaneous observations of
the declared inventory. Even identical archives cannot prove live state.
"""
from collections import Counter
import json
import ntpath
from pathlib import Path
import sys

from auditledger import file_inventory, folder_snapshots, managed_inventory, windows_audit, windows_platform
from scripts.acceptance.compare_snapshot_imports import (
    APPLICATION_FIELDS, MSI_WARNING, Parser, SNAPSHOT_LIMIT, SOFTWARE_WARNINGS, UPDATE_WARNINGS,
    application_paths, document, instant, read, require, supplied_applications, text, typed,
)


SOURCES = ("registry", "user_registry", "msi", "appx", "services", "files")
STATUSES = ("complete", "partial", "unavailable", "not_applicable", "not_configured")
PUBLIC_WARNINGS = SOFTWARE_WARNINGS | UPDATE_WARNINGS | {MSI_WARNING}
LIMIT_COUNTS = ("errors", "failures_dropped", "access_denied", "files_seen", "directories_seen",
                "binaries_seen", "reparse_skipped")


def validate(source, *, allow_missing_appx=False):
    require(isinstance(source, dict) and source["platform"] == "windows")
    require(text(source["host"]) and text(source["build"]) and text(source["release"]))
    require(isinstance(source["software"], list) and isinstance(source["updates"], list))
    require(isinstance(source.get("warnings", []), list)
            and all(isinstance(item, str) and item.strip() for item in source.get("warnings", [])))
    require(all(isinstance(item, str) and item.strip() for item in source["updates"]))
    coverage = source["software_coverage"]
    require(isinstance(coverage, dict))
    require(set(coverage) == set(SOURCES)
            or (allow_missing_appx and set(coverage) == set(SOURCES) - {"appx"}))
    grouped = {key: [] for key in SOURCES}
    for row in source["software"]:
        require(isinstance(row, dict) and row["source"] in SOURCES)
        text(row["name"])
        text(row["reference"])
        grouped[row["source"]].append(row)
    for key, rows in grouped.items():
        if key not in coverage:
            # Early XP archives predate AppX. Preserve the omission, without
            # accepting unexplained rows or inventing an observation.
            require(not rows)
            continue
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


def observation_time(*documents):
    # Prefer no claim to selecting whichever of two conflicting timestamps happens to match.
    stamps = {instant(data[key]) for data in documents for key in ("facts_captured_at", "captured_at")
              if data.get(key) is not None}
    sources = [text(data["facts_time_source"]).strip().casefold()
               for data in documents if "facts_time_source" in data]
    if "received" in sources:
        return "received", None
    if any(source in ("unknown", "missing", "unavailable") for source in sources):
        return "missing", None
    if len(stamps) != 1:
        return ("conflict" if stamps else "missing"), None
    return "known", stamps.pop()


def process_evidence_complete(value):
    # Some archives omit total. Check the returned rows and explicit limits
    # without adding an inferred count to either document.
    rows = value.get("entries", [])
    sample = windows_audit.process_sample({"status": "collected"}, {"total": len(rows), **value})
    if sample["status"] != "collected" or value.get("missing_executable_path"):
        return False
    checked = sample["value"]
    return (all("path_status" not in raw or raw["path_status"] == expected["path_status"]
                for raw, expected in zip(rows, checked["entries"]))
            and ("executable_path_not_applicable" not in value
                 or typed(value["executable_path_not_applicable"]) == typed(checked["executable_path_not_applicable"])))


def service_evidence_complete(entries):
    # Service names identify rows. Display names can repeat, and older
    # snapshots may omit state, PID and other optional columns.
    names = [row.get("name") for row in entries]
    return (all(isinstance(name, str) and name.strip() for name in names)
            and len({name.casefold() for name in names}) == len(names))


def section_status(name, sections, platform, inventory):
    if name not in sections:
        return "missing", False
    entry = sections[name]
    require(isinstance(entry, dict) and entry["status"] in windows_audit.SECTION_STATUS)
    status = entry["status"]
    if status in ("unavailable", "not_applicable"):
        require(entry.get("value") is None)
        # Never synthesize a status for a missing section. Only explicit N/A
        # is eligible, and only where the platform independently explains it.
        allowed = ((name == "secure_boot" and platform.build[:2] < (6, 2))
                   or (name in ("servicing", "uac", "disk_protection") and platform.build[0] < 6)
                   or (name == "local_accounts" and platform.role == "domain_controller"))
        return status, status == "not_applicable" and allowed
    effective, value = windows_audit._sample_fields(name, entry)
    require(isinstance(value, dict))
    tables = windows_audit._SECTION_TABLES.get(name, ())
    for field in tables:
        if field in value:
            require(isinstance(value[field], list) and all(isinstance(row, dict) for row in value[field]))
    if name == "processes" and "total" in value:
        require(type(value["total"]) is int and 0 <= value["total"] < 2**64)
    # Normalization can downgrade a claim (e.g. a truncated process list).
    # Compare the original document, never the lossy normalized representation.
    normalized = windows_audit.normalize_sections({name: entry}, role=platform.role, agentless=True).get(name, {})
    if name in ("smb", "remote_desktop"):
        normalized = windows_audit.registry_sample(name, normalized, xp=platform.build[0] < 6)
    elif name == "build":
        normalized = windows_audit.build_section(normalized, inventory)
    elif name == "system_files" and any(row.get("status") in ("partial", "unavailable", "skipped", "unreported")
                                        for table in tables for row in value.get(table, [])):
        return status, False
    reason = entry.get("reason")
    complete = (effective == normalized.get("status") == "collected"
                and bool(value) and all(field in value for field in tables)
                and reason not in windows_audit.SECTION_REASON and reason not in ("partial", "unavailable", "error")
                and (name != "processes" or process_evidence_complete(value))
                and (name != "services" or service_evidence_complete(value["entries"]))
                and value.get("status") not in ("partial", "unavailable", "not_applicable", "error")
                and not value.get("partial")
                and not value.get("missing") and not value.get("unavailable"))
    return status, complete


def compare_sections(left, right, platform, agent, direct):
    for sections in (left, right):
        require(isinstance(sections, dict) and sections.keys() <= windows_audit.SECTIONS.keys())
    rows = {}
    for name in windows_audit.SECTIONS:
        x, valid_x = section_status(name, left, platform, agent)
        y, valid_y = section_status(name, right, platform, direct)
        a, b = left.get(name, {}), right.get(name, {})
        equal = bool(a and b and typed(a) == typed(b))
        rows[name] = {
            "agent_status": x, "agentless_status": y,
            "value_equal": bool(a.get("value") and b.get("value") and typed(a["value"]) == typed(b["value"])),
            "entry_equal": equal, "complete": equal and valid_x and valid_y,
        }
    equal = sum(row["entry_equal"] for row in rows.values())
    return {
        "agent": len(left), "agentless": len(right), "equal": equal,
        "agent_only": len(left.keys() - right.keys()), "agentless_only": len(right.keys() - left.keys()),
        "different": len(left.keys() & right.keys()) - equal,
        "missing_both": len(rows) - len(left.keys() | right.keys()),
        "complete": sum(row["complete"] for row in rows.values()), "by_section": rows,
    }


def fact_rows(source, key):
    if key not in source:
        return "missing", []
    facts = source[key]
    require(isinstance(facts, dict))
    if not facts:
        return "empty", []
    if key == "registry_facts":
        # Reject dropped or rewritten rows, duplicate views and conflicting values.
        require(typed(managed_inventory.windows_registry_facts(facts)) == typed(facts))
        rows = [(ref, row) for ref, views in facts.items() for row in views]
    else:
        rows = list(facts.items())
        require(len(rows) <= 128)
        for path, row in rows:
            require(4 <= len(path) <= 384 and path.isascii() and path.isprintable()
                    and path[0].isalpha() and path[1:3] == ":\\" and isinstance(row, dict))
            require(row["status"] in ("complete", "absent", "unavailable"))
            if row["status"] == "complete":
                lines = row["lines"]
                require(isinstance(lines, list) and len(lines) <= 8192
                        and all(isinstance(line, str) and len(line.encode()) <= 4 * 1024 * 1024 for line in lines))
            else:
                require("lines" not in row)
    # An explicit observation that an object was absent is different from
    # omitting the object or being unable to read it.
    unavailable = sum(row["status"] == "unavailable" for _, row in rows)
    status = "complete" if not unavailable else "unavailable" if unavailable == len(rows) else "partial"
    return status, rows


def compare_facts(a, b, key):
    x, left = fact_rows(a, key)
    y, right = fact_rows(b, key)
    result = counts(left, right)
    return {
        **result, "agent_status": x, "agentless_status": y, "declared": key in a or key in b,
        "complete_match": x == y == "complete" and result["equal"] == len(left) == len(right),
    }


def controls(data, envelope=None):
    # Include every other declared inventory field, even extensions unknown to
    # this comparator. Their names and contents must never enter the output.
    # Only timestamps have a separate semantic comparison. Preserve their
    # declared provenance as metadata so asymmetric labels are visible.
    timestamps = {"facts_captured_at", "captured_at"}
    separate = {"software", "updates", "warnings", "registry_facts", "textfilecontent54"} | timestamps
    if envelope is None:
        separate.add("rpc_sections")
    fields = {key: value for key, value in data.items() if key not in separate}
    if envelope is not None:
        # The agent stores identity fields next to inventory, whereas the
        # direct report has a single object. Never silently prefer a duplicate.
        wrapper = {"format", "platform", "inventory", "sections", "file_walk_only"} | timestamps
        for key in envelope.keys() - wrapper:
            require(key not in fields or typed(fields[key]) == typed(envelope[key]))
            fields[key] = envelope[key]
    return list(fields.items())


def complete_msi(msi):
    if msi.get("hresult") or msi.get("failed_operation") or msi.get("fallback"):
        return False
    if "contexts" not in msi:
        return True
    contexts = msi["contexts"]
    require(isinstance(contexts, dict) and all(isinstance(row, dict) for row in contexts.values()))
    if set(contexts) != {"machine", "users"}:
        return False
    for row in contexts.values():
        records = row.get("records")
        # Enumeration may include products filtered out before export.
        if (row.get("status") != "complete" or type(records) is not int or records < 0
                or type(row.get("enumerated", records)) is not int or row.get("enumerated", records) < records
                or (records and "query_ok" in row and not row["query_ok"])
                or row.get("failed_operation") or row.get("hresult")):
            return False
    return sum(row["records"] for row in contexts.values()) == msi["records"]


def complete_file_scope(files, software):
    roots = files.get("roots", [])
    if not isinstance(roots, list) or not all(file_inventory.local_path(path) for path in roots):
        return False
    if files.get("scope") not in ("wmi_directories", "drive_roots"):
        return True
    counts = Counter(ntpath.dirname(row["reference"]).casefold() for row in software if row["source"] == "files")
    seen = {path.casefold() for path in roots}
    if files["scope"] == "drive_roots":
        return bool(seen) and counts.keys() <= seen
    # The aggregate can include separately observed drive roots. Check each
    # directory against its own rows instead of equating their sum to the total.
    directories = files.get("directories")
    if not isinstance(directories, list) or len(directories) != 2:
        return False
    for item in directories:
        if not isinstance(item, dict) or not file_inventory.local_path(item.get("path")):
            return False
        key = item["path"].casefold()
        if key in seen or item.get("status") != "collected" or item.get("records") != counts[key]:
            return False
        seen.add(key)
    return counts.keys() <= seen


def complete_controls(data):
    require(type(data.get("partial", False)) is bool)
    coverage = data["software_coverage"]
    return (not data.get("partial") and not data.get("warnings")
            and not coverage["files"].get("access_denied") and set(coverage) == set(SOURCES)
            and complete_msi(coverage["msi"]) and complete_file_scope(coverage["files"], data["software"])
            and all(entry.get("records_source") != "observed_rows" for entry in coverage.values())
            and typed(supplied_applications(data)) == typed(managed_inventory._application_facts(data))
            and all(application_state(data, key) not in ("partial", "unavailable", "error")
                    for key in APPLICATION_FIELDS))


def compare_inventory(top, direct, platform, summary):
    agent = top["inventory"]
    sections = compare_sections(top.get("sections", {}), direct.get("rpc_sections", {}), platform, agent, direct)
    registry = compare_facts(agent, direct, "registry_facts")
    files = compare_facts(agent, direct, "textfilecontent54")
    fields = counts(controls(agent, top), controls(direct))
    fields["match"] = fields["agent_only"] == fields["agentless_only"] == 0
    fields["agent_complete"] = complete_controls(agent)
    fields["agentless_complete"] = complete_controls(direct)
    status_a, time_a = observation_time(top, agent)
    status_b, time_b = observation_time(direct)
    same_time = time_a is not None and time_a == time_b
    return {
        "sections": sections, "registry_facts": registry, "textfilecontent54": files, "controls": fields,
        "time": {"agent_status": status_a, "agentless_status": status_b, "equal": same_time},
        "same_state_proven": False,
        "complete_match": (summary["exact_observations"] and summary["all_sources_complete"]
                           and summary["updates"]["agent_status"] == summary["updates"]["agentless_status"] == "complete"
                           and fields["match"] and fields["agent_complete"] and fields["agentless_complete"]
                           and sections["complete"] == len(windows_audit.SECTIONS) and registry["complete_match"]
                           and (not files["declared"] or files["complete_match"]) and same_time),
    }


def _compare(snapshot, collector, *, require_inventory=False):
    top = document(snapshot, SNAPSHOT_LIMIT)
    require(top["platform"] == "windows" and top["format"] == folder_snapshots.COLLECTOR)
    require(top.get("file_walk_only", False) is False)
    a, b = top["inventory"], document(collector, SNAPSHOT_LIMIT)
    platform = windows_platform.from_report(a)
    require(platform is not None and platform == windows_platform.from_report(b))
    legacy_xp = require_inventory and platform.family in ("Windows XP", "Windows XP Professional x64")
    left, right = (validate(data, allow_missing_appx=legacy_xp) for data in (a, b))
    require(a["host"].strip().casefold() == b["host"].strip().casefold())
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
        overstated[side] = [key for key in SOURCES if key in raw and raw[key]["status"] == "complete"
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
        x, y = a["software_coverage"].get(key), b["software_coverage"].get(key)
        both = x is not None and y is not None
        by_source[key] = {
            **counts(left[key], right[key]),
            "agent_status": x["status"] if x else "missing",
            "agentless_status": y["status"] if y else "missing",
            "scope_equal": both and scope(scope_fields, x) == scope(scope_fields, y),
            "limits_equal": (both and x.get("limited", False) == y.get("limited", False)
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
    summary = {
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
    if require_inventory:
        summary["inventory"] = compare_inventory(top, b, platform, summary)
    return summary


def compare(snapshot, collector, *, require_inventory=False):
    try:
        return _compare(snapshot, collector, require_inventory=require_inventory)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError):
        raise ValueError("Invalid or unrelated Windows inventory inputs") from None


def main(argv=None):
    try:
        parser = Parser(description=__doc__, allow_abbrev=False)
        parser.add_argument("--require-inventory", action="store_true")
        for name in ("snapshot", "collector", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args(argv)
        summary = compare(read(args.snapshot, SNAPSHOT_LIMIT), read(args.collector, SNAPSHOT_LIMIT),
                          require_inventory=args.require_inventory)
        with args.output.open("x", encoding="utf-8") as out:
            json.dump(summary, out, indent=2)
            out.write("\n")
        matched = summary["inventory"]["complete_match"] if args.require_inventory else summary["exact_observations"]
        return 0 if matched else 1
    except Exception:
        print("Cannot compare Windows inventory inputs or write a new report.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
