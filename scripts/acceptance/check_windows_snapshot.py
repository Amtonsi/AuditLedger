"""Check one Windows agent inventory offline, without executing OVAL tests.

Use the normal Python inventory parser and the native server importer. Output
contains only counters, SHA-256 digests and flags. Optional XML profiles are
used to measure which objects the snapshot can supply, with and without its
registry section. No comparison report or external system facts are accepted.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile

from auditledger import managed_inventory, oval, windows_audit
from .replay_scanoval import bounded_read, sha, unique_object


def view_counts(fields):
    # Match the server's ASCII case-insensitive index, retaining conflicting
    # values as unavailable for the affected view only.
    lower = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
    unique = {}
    for reference, rows in fields.items():
        for row in rows:
            key = reference.translate(lower), row["windows_view"]
            if unique.setdefault(key, row) != row:
                unique[key] = None
    counts = {"64_bit": Counter(), "32_bit": Counter()}
    for (_, view), row in unique.items():
        counts[view][row["status"] if row is not None else "unavailable"] += 1
    return [
        {"windows_view": view, "present": items["complete"], "absent": items["absent"],
         "unavailable": items["unavailable"]} for view, items in counts.items() if items
    ]


def system_file_counts(sections):
    """Check the collector shape independently of the report reader."""
    raw = sections.get("system_files")
    if raw is None or raw.get("status") not in ("collected", "partial"):
        return {}
    data = raw.get("value")
    if isinstance(data, dict) and data.keys() == {"status", "value"}:
        data = data["value"]
    if not isinstance(data, dict) or not all(
            isinstance(data.get(key), list) and all(isinstance(row, dict) for row in data[key])
            for key in ("files", "folders")):
        raise ValueError("Invalid system file sample")
    normalized = windows_audit.normalize_sections(sections)
    if (normalized.get("system_files", {}).get("value") != data
            or windows_audit.section_value(sections, "system_files") != data):
        raise ValueError("System file sample changed on import")
    return {key: len(data[key]) for key in ("files", "folders")}


def inventory(raw):
    snapshot = json.loads(raw, object_pairs_hook=unique_object)
    if (not isinstance(snapshot, dict) or snapshot.get("format") != "auditledger-windows-offline/1"
            or snapshot.get("platform") != "windows" or snapshot.get("file_walk_only")
            or not isinstance(snapshot.get("inventory"), dict) or not snapshot.get("captured_at")):
        raise ValueError("Expected a standalone Windows agent inventory with a collection timestamp")
    source = snapshot["inventory"]
    fields = source.get("registry_facts")
    if not isinstance(fields, dict) or not fields:
        raise ValueError("The snapshot contains no registry observations")
    normalized = managed_inventory.windows_report(json.dumps(source, allow_nan=False, ensure_ascii=False).encode())
    if normalized.get("registry_facts") != fields:
        raise ValueError("Registry observations changed on import")
    return len(fields), view_counts(fields), system_file_counts(snapshot.get("sections", {}))


def checked_counts(values, allowed):
    if not isinstance(values, dict) or values.keys() - allowed or any(
            type(value) is not int or value < 0 for value in values.values()):
        raise ValueError("Unexpected inventory counters")
    return values


def projection(coverage):
    keys = {"available", "incomplete", "missing"}
    checked_counts({k: coverage[k] for k in keys}, keys)
    if coverage.keys() - keys - {"diagnostics"}:
        raise ValueError("Unexpected coverage fields")
    if "diagnostics" in coverage:
        diag = coverage["diagnostics"]
        checked_counts({k: v for k, v in diag.items() if k != "gaps"},
                       {"confirmed_absent", "not_applicable", "error", "not_collected", "partial",
                        "mentions_absence", "mentions_error"})
        gaps = checked_counts(diag["gaps"], {"file", "registry", "environment", "service", "variable",
                                             "wmi", "cmdlet", "xml", "text", "appx", "other"})
        if sum(gaps.values()) != coverage["incomplete"] + coverage["missing"]:
            raise ValueError("Gap count is inconsistent")
    return coverage


def check(snapshot, native_test, profiles=()):
    if len(profiles) > 8:
        raise ValueError("At most eight object profiles may be compared")
    raw = bounded_read(snapshot, 128 * 1024 * 1024)
    records, views, system_files = inventory(raw)
    digests = []
    with tempfile.TemporaryDirectory(prefix="audit-inventory-") as directory:
        root = Path(directory).resolve()
        (root / "snapshot.json").write_bytes(raw)
        for index, path in enumerate(profiles):
            data = bounded_read(path, oval.MAX_DEFINITIONS_FILE)
            digest = sha(data)
            if digest in digests:
                raise ValueError("Duplicate profile")
            digests.append(digest)
            (root / f"profile-{index}.xml").write_bytes(data)
        subprocess.run([str(native_test.resolve(strict=True)), "--exact",
                        "oval_windows_facts::tests::native_snapshot_quality", "--test-threads=1"],
                       cwd=root, check=True, timeout=900, stdin=subprocess.DEVNULL,
                       env={**os.environ, "AUDITLEDGER_QA_INVENTORY_DIR": str(root)},
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        native = json.loads(bounded_read(root / "quality.json", 1024 * 1024), object_pairs_hook=unique_object)
    if (native["snapshot_sha256"] != sha(raw) or native["registry_records"] != records
            or native["registry_views"] != views or type(native["audit_incomplete"]) is not bool):
        raise ValueError("The two imports do not agree")
    if checked_counts(native.get("system_files", {}), {"files", "folders"}) != system_files:
        raise ValueError("System file imports do not agree")
    sections = checked_counts(native["audit_sections"],
                              {"collected", "partial", "not_applicable", "unavailable", "other"})
    incomplete = bool(sections.get("partial") or sections.get("unavailable"))
    if native["audit_incomplete"] != incomplete:
        raise ValueError("The import warning does not describe the audit sections")
    measured = []
    for expected, item in zip(digests, native["profiles"], strict=True):
        if item["profile_sha256"] != expected:
            raise ValueError("Different object profile used during import")
        before, after = (projection(item[key]) for key in ("without_registry", "with_registry"))
        if sum(before[k] - after[k] for k in ("available", "missing", "incomplete")):
            raise ValueError("Inconsistent object totals for the same inventory")
        measured.append({"profile_sha256": expected, "without_registry": before, "with_registry": after,
                         "additional_available": after["available"] - before["available"]})
    return {"schema": "auditledger.windows-inventory-quality/1", "snapshot_sha256": sha(raw),
            "registry_records": records, "registry_views": views, "timestamp_preserved": True,
            "registry_preserved": True, "audit_incomplete": incomplete, "audit_sections": sections,
            "system_files": system_files,
            "profiles": measured}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", required=True, type=Path)
    parser.add_argument("--native-test", required=True, type=Path)
    parser.add_argument("--profile", default=[], action="append", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = check(args.snapshot, args.native_test, args.profile)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(json.dumps({"registry_records": result["registry_records"],
                      "audit_incomplete": result["audit_incomplete"],
                      "additional_available": [profile["additional_available"] for profile in result["profiles"]]}))


if __name__ == "__main__":
    main()
