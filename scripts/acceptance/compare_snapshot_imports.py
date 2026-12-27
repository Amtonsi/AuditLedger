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

from auditledger import folder_snapshots, managed_inventory, windows_audit, windows_platform
from auditledger.sources.base import json_document


MAX_EXPORT = 256 * 1024 * 1024
SNAPSHOT_LIMIT = folder_snapshots.MAX_BYTES
WARNING = "windows_audit_incomplete"
MSI_WARNING = "msi_ex_unavailable"
SOFTWARE_WARNINGS = {"software_unavailable", "software_truncated", "software_rows_invalid",
                     "windows_software_incomplete"}
UPDATE_WARNINGS = {"updates_unavailable", "updates_truncated", "updates_rows_invalid"}
IMPORT_WARNINGS = {WARNING, MSI_WARNING} | SOFTWARE_WARNINGS | UPDATE_WARNINGS
APPLICATION_FIELDS = ("program_files", "java_home", "thunderbird_home", "firefox_home",
                      "nodejs_home", "nodejs_packages")


def require(valid):
    if not valid:
        raise ValueError("Invalid snapshot or server export")


def document(data, limit):
    require(isinstance(data, bytes) and 0 < len(data) <= limit)
    doc = json_document(data.decode("utf-8-sig"))  # Reject duplicate keys and non-finite numbers.
    require(isinstance(doc, dict))
    if b"\\u" in data:
        # A lone surrogate can pass json.loads but is not a Unicode scalar.
        json.dumps(doc, ensure_ascii=False).encode("utf-8")
    return doc


def instant(value):
    # Independently check the original offset and all digits, including Windows
    # ticks that datetime.fromisoformat would silently discard.
    m = re.fullmatch(r"(\d{4}(?:-\d\d-\d\d|\d{4})[Tt ]\d\d(?::\d\d:\d\d|\d{4}))"
                     r"(?:[.,](\d+))?([Zz]|[+-]\d\d:?[0-5]\d)", value, re.ASCII)
    require(m)
    return datetime.fromisoformat(m[1] + m[3].upper()), (m[2] or "").rstrip("0")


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
            # A display version does not replace the two original file version fields.
            versions = ()
            if source == "files":
                versions = tuple(item.get(key, "") if imported else managed_inventory.text(item.get(key), 160)
                                 for key in ("file_version", "product_version"))
            result[identity, source, item["reference"], view, versions] += 1
    return result


def retained(original, saved, *, allow_partial=False):
    # Normalization can append derived fields, but must not silently discard a supplied observation.
    if isinstance(original, dict):
        if not isinstance(saved, dict):
            return False
        for key, value in original.items():
            if allow_partial and key == "status" and value == "complete" and saved.get(key) == "partial":
                continue
            if key not in saved or not retained(value, saved[key], allow_partial=allow_partial):
                return False
        return True
    if isinstance(original, list):
        return (isinstance(saved, list) and len(original) == len(saved)
                and all(retained(a, b, allow_partial=allow_partial) for a, b in zip(original, saved)))
    return type(original) is type(saved) and original == saved


def section_diagnostics(entry, status):
    """Recognized reasons survive import, including signed and unsigned Windows errors."""
    reason = entry.get("reason")
    if not isinstance(reason, str) or reason not in windows_audit.SECTION_REASON:
        return {}
    if reason not in windows_audit.NATIVE_SECTION_REASON:
        return {"reason": reason}
    if status != "unavailable":
        return {}
    code = entry.get("code")
    if type(code) is int and -(2**31) <= code < 2**32:
        return {"reason": reason, "code": code}
    return {"reason": reason}


def sections_preserved(source, saved, *, platform, inventory):
    if not source:
        return False
    xp = platform.build[0] < 6
    unsupported = {"servicing", "uac", "disk_protection"} if xp else set()
    if platform.build[:2] < (6, 2):
        unsupported.add("secure_boot")
    # The build can be derived from inventory. Other missing sections may
    # become placeholders, never measurements.
    for name in saved.keys() - source.keys():
        placeholder = {"status": "not_applicable" if name in unsupported else "unavailable"}
        if name == "build":
            placeholder = windows_audit.build_section(None, inventory)
        if typed(saved[name]) != typed(placeholder):
            return False
    for name, entry in source.items():
        if not isinstance(entry, dict) or name not in saved or not isinstance(saved[name], dict):
            return False
        status, value = windows_audit._sample_fields(name, entry)
        actual = saved[name]
        # Old editions do not support these features. Their placeholder diagnostics
        # are intentionally discarded when the section is marked not applicable.
        inapplicable = name in unsupported
        expected = section_diagnostics(entry, status)
        if inapplicable and actual.get("status") == "not_applicable":
            expected = {}
        if typed(expected) != typed({k: actual[k] for k in ("reason", "code") if k in actual}):
            return False
        if status in ("unavailable", "unknown", "not_applicable"):
            expected_status = "not_applicable" if status == "not_applicable" or inapplicable else "unavailable"
            if (value not in (None, {}, []) or actual.get("status") != expected_status
                    or actual.get("value") not in (None, {}, [])):
                return False
            continue
        if status == "partial" and actual.get("status") == "collected":
            # Only the explicitly validated legacy samples can be upgraded.
            if name not in ("system_files", "processes") and not (xp and name in ("smb", "remote_desktop")):
                return False
            if folder_snapshots._offline_sections({name: entry}, xp=xp)[name].get("status") != "collected":
                return False
        if xp and name == "remote_desktop" and isinstance(value, dict) and value.get("nla") is None:
            value = {**value, "nla": "not_applicable"}
        if (status not in ("collected", "partial") or actual.get("status") not in ("collected", "partial")
                or not isinstance(value, dict) or not retained(value, actual.get("value"))):
            return False
    return True


def coverage_preserved(inventory, local, server, platform):
    """Use the supplied counts and limitations, even if both importers agree."""
    if "software_coverage" not in inventory:
        return "software_coverage" not in local and "software_coverage" not in server
    source, saved = inventory["software_coverage"], local.get("software_coverage")
    if not isinstance(source, dict) or not isinstance(saved, dict):
        return False
    # Check derived statuses and defaults, then verify the original observations
    # independently. A matching pair of normalized outputs is not sufficient.
    expected = managed_inventory.windows_coverage(source, platform)
    managed_inventory._limit_software_coverage(
        expected, inventory["software"], inventory.get("warnings", []), inventory)
    if not (typed(expected) == typed(saved) == typed(server.get("software_coverage"))):
        return False
    counts = Counter(row["source"] for row in inventory["software"])
    for name, entry in source.items():
        actual = saved.get(name)
        if not isinstance(entry, dict) or not isinstance(actual, dict):
            return False
        if name == "appx" and platform.build[:2] < (6, 2) and not entry.get("records"):
            if typed(actual) != typed({"status": "not_applicable", "records": 0}):
                return False
            continue
        fields = entry.copy()
        inferred = "records" not in entry and entry.get("status") in ("complete", "partial") and counts[name] > 0
        if inferred:
            if (actual.get("records_source") != "observed_rows" or type(actual.get("records")) is not int
                    or actual["records"] != counts[name]):
                return False
        elif "records_source" in actual:
            return False
        if fields.get("limited") is False:
            if actual.get("limited", False) is not False:
                return False
            del fields["limited"]
        if not retained(fields, actual, allow_partial=True):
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


def warning_counts(warnings):
    require(isinstance(warnings, list))
    counts = Counter()
    for item in warnings:
        require(isinstance(item, str) and item.strip())
        # A stray space must not turn a tracked code into an ignored advisory.
        # Free-text server advisories remain outside this comparison.
        if item.strip() in IMPORT_WARNINGS:
            require(item == item.strip())
            counts[item] += 1
    return counts


def audit(report):
    sections = report["audit"]["sections"]
    require(isinstance(sections, dict))
    return sections, warning_counts(report["warnings"])


def registry(report):
    if "registry_facts" not in report:
        return None
    fields = report["registry_facts"]
    require(isinstance(fields, dict) and all(isinstance(items, list) and items
            and all(isinstance(row, dict) for row in items) for items in fields.values()))
    return typed(fields)


def supplied_applications(source):
    # Empty optional paths may be serialized as null. Keep typed observations
    # even when no installation path was observed.
    fields = {k: source[k] for k in APPLICATION_FIELDS if source.get(k) is not None}
    if isinstance(fields.get("program_files"), dict):
        slots = {k: v for k, v in fields.pop("program_files").items() if v is not None}
        if slots:
            fields["program_files"] = slots
    if isinstance(fields.get("nodejs_home"), dict):
        home = fields["nodejs_home"] = fields["nodejs_home"].copy()
        for view in ("native", "wow64"):
            row = home.get(view)
            if (isinstance(row, dict) and isinstance(row.get("key"), str)
                    and row["key"].isascii() and row["key"].lower() == r"software\node.js"):
                home[view] = {**row, "key": r"SOFTWARE\Node.js"}
    return fields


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
    platform = windows_platform.from_report(source)
    require(platform is not None)
    left, local_warnings = audit(local)
    right, server_warnings = audit(server)
    incoming_warnings = warning_counts(source.get("warnings", []))
    msi_fallback = MSI_WARNING in incoming_warnings
    expected = windows_audit.SECTIONS.keys()
    require(left.keys() == expected)
    common = expected & right.keys()
    matched = sum(typed(left[key]) == typed(right[key]) for key in common)
    sections = {"expected": len(expected), "supplied": len(expected & doc["sections"].keys()),
                "matched": matched, "different": len(common) - matched,
                "missing": len(expected - common), "extra": len(right.keys() - expected)}
    counts = {"input": original.total(), "python": evidence(original, local["software"]),
              "server": evidence(original, server["software"])}
    # Application roots and typed package metadata can be present even when
    # there are no software or registry rows for a particular product.
    def applications(report):
        return {key: report[key] for key in APPLICATION_FIELDS if key in report}

    supplied = supplied_applications(source)
    source_identity = managed_inventory.windows_node_identity(doc, text(source["host"]), source)
    # Raw codes may be deduplicated on import. The two imported documents
    # must still agree on the multiplicity of each tracked warning.
    source_warnings = incoming_warnings.keys() & (SOFTWARE_WARNINGS | UPDATE_WARNINGS)
    flags = {
        "source_sections_match": all(sections_preserved(doc["sections"], saved, platform=platform, inventory=source)
                                     for saved in (left, right)),
        "software_bindings_match": (bindings(source["software"], modern=source["release"].startswith("10.0."))
                                    == bindings(local["software"], imported=True)
                                    == bindings(server["software"], imported=True)),
        "node_identity_match": (typed(source_identity) == typed(local.get("node_identity"))
                                == typed(server.get("node_identity"))),
        "application_fields_match": typed(supplied) == typed(applications(local)) == typed(applications(server)),
        "application_paths_match": application_paths(source) == application_paths(local) == application_paths(server),
        "updates_match": (updates_match(source, local, server)
                          and source.get("update_scope") == local.get("update_scope") == server.get("update_scope")
                          and all(local_warnings[code] == server_warnings[code] for code in UPDATE_WARNINGS)),
        "host_match": text(source["host"]) == text(local["host"]) == text(server["host"]),
        # Both importers trim the WMI caption. Exported fields must already have their final form.
        "os_match": (text(source["os"]).strip(" ") == text(local["os"]) == text(server["os"])
                     and all(text(source[key]) == text(local[key]) == text(server[key])
                             for key in ("release", "build", "architecture"))),
        "timestamp_match": (instant(doc["captured_at"]) == instant(local["facts_captured_at"])
                            == instant(server["facts_captured_at"]) and server.get("facts_time_source") != "received"),
        "warning_match": (local_warnings == server_warnings and source_warnings <= local_warnings.keys()
                          and msi_fallback == (MSI_WARNING in local_warnings)),
        "registry_match": registry(source) == registry(local) == registry(server),
        "software_match": software(local["software"]) == software(server["software"]),
        "coverage_match": coverage_preserved(source, local, server, platform),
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
