"""Compare a standalone Windows inventory and its server JSON export locally.

Only counts and equality flags are emitted. This checks import fidelity, not
the validity of the recorded observations or any OVAL outcomes.
"""
import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
import sys

from auditledger import folder_snapshots, managed_inventory, windows_audit
from auditledger.sources.base import json_document


MAX_EXPORT = 256 * 1024 * 1024
SNAPSHOT_LIMIT = folder_snapshots.MAX_BYTES
WARNING = "windows_audit_incomplete"
MSI_WARNING = "msi_ex_unavailable"
SOFTWARE_WARNINGS = {"software_unavailable", "software_truncated", "software_rows_invalid",
                     "windows_software_incomplete"}
UPDATE_WARNINGS = {"updates_unavailable", "updates_truncated", "updates_rows_invalid"}
APPLICATION_FIELDS = ("program_files", "java_home", "thunderbird_home", "firefox_home",
                      "nodejs_home", "nodejs_packages")


def require(valid):
    if not valid:
        raise ValueError("Invalid snapshot or server export")


def document(data, limit):
    require(isinstance(data, bytes) and 0 < len(data) <= limit)
    doc = json_document(data.decode("utf-8"))  # Reject duplicate keys and non-finite numbers.
    require(isinstance(doc, dict))
    if b"\\u" in data:
        # A lone surrogate can pass json.loads but is not a Unicode scalar.
        json.dumps(doc, ensure_ascii=False).encode("utf-8")
    return doc


def instant(value):
    # Keep sub-microsecond digits that datetime.fromisoformat would silently drop.
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:[0-5]\d)", value, re.ASCII)
    require(m)
    return datetime.fromisoformat(m[1] + m[3]), (m[2] or "").rstrip("0")


def typed(value):
    # Ordinary Python equality conflates False, 0 and 0.0 even inside nested lists.
    return json.dumps(value, sort_keys=True, allow_nan=False, ensure_ascii=False)


def text(value):
    require(isinstance(value, str) and value.strip())
    return value


def pairs(rows, *, imported=False):
    require(isinstance(rows, list))
    found = Counter()
    for row in rows:
        text(row["name"])
        entries = row["evidence"] if imported else [row]
        require(isinstance(entries, list) and entries)
        for item in entries:
            found[text(item["source"]), text(item["reference"])] += 1
    return found


def evidence(original, rows):
    saved = pairs(rows, imported=True)
    return {"total": saved.total(), "matched": (original & saved).total(),
            "missing": (original - saved).total(), "extra": (saved - original).total()}


def software(rows):
    # Presentation order can differ. Preserve multiplicity, all typed columns,
    # and the relationship of each evidence record to its program.
    return Counter(typed({**row, "evidence": sorted(row["evidence"], key=typed)}) for row in rows)


def bindings(rows, *, imported=False, modern=False):
    # Equal (source, reference) totals cannot prove that each program kept its own evidence.
    result = Counter()
    for row in rows:
        if modern and not imported:
            row = managed_inventory._modern_file_version(row)
        identity = tuple(managed_inventory.text(row.get(field), limit).casefold()
                         for field, limit in (("name", 320), ("version", 160), ("vendor", 320)))
        for item in row["evidence"] if imported else [row]:
            source, view = item["source"], item.get("registry_view")
            if source not in ("registry", "user_registry") or type(view) is not int or view not in (32, 64):
                view = None
            result[identity, source, item["reference"], view] += 1
    return result


def retained(original, saved):
    # Normalization can append derived fields, but must not silently discard a supplied observation.
    if isinstance(original, dict):
        return isinstance(saved, dict) and all(k in saved and retained(v, saved[k]) for k, v in original.items())
    if isinstance(original, list):
        return (isinstance(saved, list) and len(original) == len(saved)
                and all(retained(a, b) for a, b in zip(original, saved)))
    return type(original) is type(saved) and original == saved


def sections_preserved(source, saved, *, xp):
    if not source:
        return False
    for name, entry in source.items():
        if not isinstance(entry, dict) or name not in saved or not isinstance(saved[name], dict):
            return False
        status, value = windows_audit._sample_fields(name, entry)
        actual = saved[name]
        if status in ("unavailable", "unknown", "not_applicable"):
            if (value not in (None, {}, []) or actual.get("status") not in ("unavailable", "not_applicable")
                    or (status == "not_applicable" and actual.get("status") != status)):
                return False
            continue
        if xp and name == "remote_desktop" and isinstance(value, dict) and value.get("nla") is None:
            value = {**value, "nla": "not_applicable"}
        if (status not in ("collected", "partial") or actual.get("status") not in ("collected", "partial")
                or not isinstance(value, dict) or not retained(value, actual.get("value"))):
            return False
    return True


def updates_match(source, local, server):
    # Both importers deduplicate IDs. A shared omission or truncation is still a loss.
    raw = source.get("updates", [])
    if not isinstance(raw, list) or not all(isinstance(item, str) and item.strip() for item in raw):
        return False
    expected = Counter({typed(item.strip()) for item in raw})
    return (isinstance(local["updates"], list) and isinstance(server["updates"], list)
            and expected == Counter(map(typed, local["updates"])) == Counter(map(typed, server["updates"])))


def audit(report):
    sections, warnings = report["audit"]["sections"], report["warnings"]
    require(isinstance(sections, dict) and isinstance(warnings, list)
            and all(isinstance(item, str) for item in warnings))
    # Importers preserve these availability flags. Server-only advisories
    # added by later catalog/OVAL assessment are outside this comparison.
    return sections, set(warnings) & ({WARNING, MSI_WARNING} | SOFTWARE_WARNINGS | UPDATE_WARNINGS)


def registry(report):
    if "registry_facts" not in report:
        return None
    fields = report["registry_facts"]
    require(isinstance(fields, dict) and all(isinstance(items, list) and items
            and all(isinstance(row, dict) for row in items) for items in fields.values()))
    return typed(fields)


def application_paths(report):
    """Compare nonempty paths in their original views without publishing them."""
    paths = {}

    def keep(slot, value):
        if isinstance(value, str) and value:
            paths[slot] = value

    for key in ("java_home", "thunderbird_home"):
        keep(key, report.get(key))
    folders = report.get("program_files")
    if isinstance(folders, dict):
        for key in ("directory", "directory_x86"):
            keep(("program_files", key), folders.get(key))
    for key in ("firefox_home", "nodejs_home"):
        home = report.get(key)
        if not isinstance(home, dict):
            continue
        for view in ("native", "wow64"):
            if isinstance(home.get(view), dict):
                keep((key, view), home[view].get("value"))
        if key == "firefox_home" and isinstance(home.get("users"), list):
            for index, row in enumerate(home["users"]):
                if isinstance(row, dict):
                    keep((key, "users", index), row.get("value"))
    return paths


def _compare(raw, exported):
    doc = document(raw, SNAPSHOT_LIMIT)
    server = document(exported, MAX_EXPORT)["report"]
    source = doc["inventory"]
    require(doc["format"] == folder_snapshots.COLLECTOR and doc["platform"] == source["platform"] == "windows"
            and not doc.get("file_walk_only") and isinstance(doc["sections"], dict)
            and isinstance(server, dict) and server.get("platform", "windows") == "windows")
    original = pairs(source["software"])
    # Parsing uses a documentation address, with port probing disabled by the importer.
    local = folder_snapshots.parse(raw, "192.0.2.1")
    left, local_warnings = audit(local)
    right, server_warnings = audit(server)
    incoming_warnings = source.get("warnings", [])
    msi_fallback = isinstance(incoming_warnings, list) and MSI_WARNING in incoming_warnings
    expected = windows_audit.SECTIONS.keys()
    require(left.keys() == expected)
    common = expected & right.keys()
    matched = sum(typed(left[key]) == typed(right[key]) for key in common)
    sections = {"expected": len(expected), "matched": matched, "different": len(common) - matched,
                "missing": len(expected - common), "extra": len(right.keys() - expected)}
    counts = {"input": original.total(), "python": evidence(original, local["software"]),
              "server": evidence(original, server["software"])}
    # Application roots and typed package metadata can be present even when
    # there are no software or registry rows for a particular product.
    def applications(report):
        return {key: report[key] for key in APPLICATION_FIELDS if key in report}

    flags = {
        "source_sections_match": all(sections_preserved(doc["sections"], saved, xp=source["release"].startswith("5."))
                                     for saved in (left, right)),
        "software_bindings_match": (bindings(source["software"], modern=source["release"].startswith("10.0."))
                                    == bindings(local["software"], imported=True)
                                    == bindings(server["software"], imported=True)),
        "node_identity_match": typed(local.get("node_identity")) == typed(server.get("node_identity")),
        "application_fields_match": typed(applications(local)) == typed(applications(server)),
        "application_paths_match": application_paths(source) == application_paths(local) == application_paths(server),
        "updates_match": (updates_match(source, local, server)
                          and local.get("update_scope") == server.get("update_scope")
                          and (local_warnings & UPDATE_WARNINGS) == (server_warnings & UPDATE_WARNINGS)),
        "host_match": text(source["host"]) == text(local["host"]) == text(server["host"]),
        # Both importers trim the WMI caption. Exported fields must already have their final form.
        "os_match": (text(source["os"]).strip(" ") == text(local["os"]) == text(server["os"])
                     and all(text(source[key]) == text(local[key]) == text(server[key])
                             for key in ("release", "build", "architecture"))),
        "timestamp_match": (instant(doc["captured_at"]) == instant(local["facts_captured_at"])
                            == instant(server["facts_captured_at"]) and server.get("facts_time_source") != "received"),
        "warning_match": (local_warnings == server_warnings and msi_fallback == (MSI_WARNING in local_warnings)),
        "registry_match": registry(source) == registry(local) == registry(server),
        "software_match": software(local["software"]) == software(server["software"]),
        "coverage_match": typed(local["software_coverage"]) == typed(server["software_coverage"]),
    }
    observations = sum(map(len, source.get("registry_facts", {}).values()))
    exact = (all(flags.values()) and matched == len(expected) and not sections["extra"]
             and bool(original) and all(counts[key]["matched"] == original.total() == counts[key]["total"]
                                        for key in ("python", "server")))
    return {**flags, "sections": sections, "registry_observations": observations,
            "application_fields": {"python": len(applications(local)), "server": len(applications(server))},
            "updates": {"python": len(local["updates"]), "server": len(server["updates"])},
            "software_rows": {"python": len(local["software"]), "server": len(server["software"])},
            "evidence": counts, "exact": exact}


def compare(raw: bytes, exported: bytes) -> dict:
    try:
        return _compare(raw, exported)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError):
        raise ValueError("Invalid snapshot or server export") from None


def read(path, limit):
    require(path.is_file() and 0 < path.stat().st_size <= limit)
    with path.open("rb") as stream:
        return stream.read(limit + 1)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("Invalid arguments")


def main(argv=None):
    try:
        parser = Parser(description=__doc__, allow_abbrev=False)
        for name in ("snapshot", "server-export", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args(argv)
        result = compare(read(args.snapshot, SNAPSHOT_LIMIT), read(args.server_export, MAX_EXPORT))
        with args.output.open("x", encoding="utf-8") as out:
            json.dump(result, out, indent=2)
            out.write("\n")
        return 0 if result["exact"] else 1
    except Exception:
        # OS, parser and import errors may contain a private path or source data.
        print("Cannot compare snapshot inputs or write a new report.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
