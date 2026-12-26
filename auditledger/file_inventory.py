"""Продолжение инвентаризации файлов Windows на стороне сервера и происхождение данных каждого прохода."""

from datetime import datetime, timedelta, timezone
from ntpath import basename, dirname, normcase, splitdrive
import re

from . import snapshot_storage
from .model import canonical
from .sources.base import CatalogError


MAX_AGE = timedelta(days=7)
# Предел согласован с остальными downstream file-evidence коллекциями.
MAX_FILE_EVIDENCE = 32_768
MAX_FAILURES = 4096
MAX_COUNT = 2**63 - 1
COUNTERS = ("files_seen", "directories_seen", "binaries_seen", "reparse_skipped", "errors", "access_denied")
SUM_METRICS = ("directory_batches", "directory_entries_scanned", "elapsed_ms")
LATEST_METRICS = {"effective_directory_entries": "directory_entries", "effective_records": "records",
                  "pass_in_run": None}
STOP_REASONS = frozenset(("complete", "deadline", "directory_batch", "record_count", "record_bytes"))
FAILURE_OPERATIONS = frozenset((
    "directory_metadata", "directory_required", "read_dir", "read_dir_entry", "entry_metadata",
    "depth_limit", "path_limit", "evidence_open", "version_info_size", "version_info_read",
))
NAME = re.compile(r'[^\\/:*?"<>|\x00-\x1f\x7f]+\Z')
DEVICE = re.compile(r"(?i)^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)")


def utf16_units(value):
    try:
        return len(value.encode("utf-16-le")) // 2
    except UnicodeEncodeError:
        return None


def local_name(value):
    return (isinstance(value, str) and (units := utf16_units(value)) is not None and units <= 255
            and NAME.fullmatch(value) and value[-1] not in " ." and not DEVICE.match(value))


def local_path(value):
    if not isinstance(value, str) or (units := utf16_units(value)) is None or units > 384:
        return False
    drive, path = splitdrive(value)
    return (re.fullmatch(r"[A-Za-z]:", drive) and path.startswith("\\")
            and (path == "\\" or all(local_name(part) for part in path[1:].split("\\"))))


def validated_failure(value):
    if not isinstance(value, dict) or set(value) != {"operation", "path", "raw_os_error"}:
        return None
    operation = value["operation"]
    path = value["path"]
    code = value["raw_os_error"]
    if (operation not in FAILURE_OPERATIONS or not local_path(path)
            or not (code is None or type(code) is int and -2**31 <= code < 2**31)):
        return None
    return {"operation": operation, "path": path, "raw_os_error": code}


def validated_cursor(value):
    if (not isinstance(value, dict) or set(value) != {"version", "stamp", "root", "frames"}
            or type(value["version"]) is not int or value["version"] != 1
            or not isinstance(value["stamp"], str) or not re.fullmatch(r"[a-f0-9]{64}", value["stamp"])
            or type(value["root"]) is not int or not 0 <= value["root"] < 26
            or not isinstance(value["frames"], list) or not 1 <= len(value["frames"]) <= 128):
        return None
    parent = None
    for frame in value["frames"]:
        if (not isinstance(frame, dict) or set(frame) != {"path", "after"} or not local_path(frame["path"])
                or (frame["after"] != "" and not local_name(frame["after"]))):
            return None
        if parent is None:
            if len(frame["path"]) != 3:
                return None
        elif dirname(frame["path"]) != parent["path"] or basename(frame["path"]) != parent["after"]:
            return None
        parent = frame
    return value


def previous_pass(db, operation, candidate, scope_key, *, now=None):
    now = now or datetime.now(timezone.utc)
    row = db.execute("""
        SELECT s.project_id, s.operation_id, host(s.asset) AS asset, s.report, s.sha256
        FROM managed_inventory_snapshots s JOIN server_operations o ON o.id = s.operation_id
        WHERE s.project_id = %s AND s.asset = %s AND lower(s.hostname) = lower(%s) AND s.platform = 'windows'
          AND s.transport IN ('ssh', 'winrm', 'winrm-http')
          AND s.origin_snapshot_id IS NULL AND o.task_id = %s AND s.captured_at >= %s AND s.operation_id <> %s
        ORDER BY s.captured_at DESC, s.id DESC LIMIT 1
    """, (operation["project_id"], candidate["asset"], candidate["hostname"], operation["task_id"],
          now - MAX_AGE, operation["id"])).fetchone()
    if row is None:
        return None
    try:
        report = snapshot_storage.open_snapshot(row)["report"]
        session = report.get("file_walk") or {}
        if session.get("scope") != scope_key or not validated_cursor(session.get("cursor")):
            return None
        started = datetime.fromisoformat(session.get("started_at", ""))
        if started.tzinfo is not None and now - MAX_AGE <= started <= now:
            return report
    except (CatalogError, TypeError, ValueError):
        # Непригодная контрольная точка не должна препятствовать новой авторизованной проверке.
        return None
    return None


def file_identity(row):
    return tuple(row.get(field, "").casefold() for field in ("name", "version", "vendor"))


def keep_previous_files(software, previous, started_at):
    # Only the new pass supersedes a path. Distinct observations at an
    # untouched path must survive together, even across multiple passes.
    current_paths, carried = set(), set()
    evidence_count = 0
    rows = {}
    for row in software:
        if row["kind"] == "file":
            rows[file_identity(row)] = row
            evidence_count += len(row["evidence"])
            current_paths.update(normcase(item["reference"]) for item in row["evidence"])
    for old in previous.get("software", []):
        if old.get("kind") != "file":
            continue
        identity = file_identity(old)
        for item in old["evidence"]:
            path = item["reference"]
            if not local_path(path) or normcase(path) in current_paths:
                continue
            detail = {key: value for key, value in item.items()
                      if key not in ("reference", "observed_at", "previous_pass")}
            signature = (identity, normcase(path), canonical(detail))
            if signature in carried:
                continue
            if evidence_count >= MAX_FILE_EVIDENCE:
                return True
            carried.add(signature)
            target = rows.get(identity)
            if target is None:
                target = {**old, "evidence": []}
                rows[identity] = target
                software.append(target)
            target["evidence"].append({**item, "observed_at": item.get("observed_at") or started_at,
                                       "previous_pass": True})
            evidence_count += 1
    return False


def count(value):
    return value if type(value) is int and 0 <= value <= MAX_COUNT else None


def merge_failures(files, old_files):
    previous = old_files.get("failures") if isinstance(old_files.get("failures"), list) else []
    current = files.get("failures") if isinstance(files.get("failures"), list) else []
    if "failures" in old_files or "failures" in files:
        retained = previous + current
        overflow = max(0, len(retained) - MAX_FAILURES)
        files["failures"] = retained[:MAX_FAILURES]
    else:
        overflow = 0
    old_dropped = count(old_files.get("failures_dropped"))
    current_dropped = count(files.get("failures_dropped"))
    if old_dropped is not None or current_dropped is not None or overflow:
        files["failures_dropped"] = min(
            MAX_COUNT, (old_dropped or 0) + (current_dropped or 0) + overflow)


def merge_progress_metrics(files, progress, old_files):
    for field in SUM_METRICS:
        current = count(progress.get(field))
        previous = count(old_files.get(field))
        if current is not None or previous is not None:
            files[field] = min(MAX_COUNT, (current or 0) + (previous or 0))
    limits = progress.get("limits") if isinstance(progress.get("limits"), dict) else {}
    for field, limit in LATEST_METRICS.items():
        current = count(progress.get(field))
        if current is None and limit is not None:
            current = count(limits.get(limit))
        previous = count(old_files.get(field))
        if current is not None:
            files[field] = current
        elif previous is not None:
            files[field] = previous
    reasons = {}
    if isinstance(old_files.get("stop_reasons"), dict):
        reasons = {reason: value for reason in STOP_REASONS
                   if (value := count(old_files["stop_reasons"].get(reason))) is not None and value > 0}
    reason = progress.get("stop_reason")
    if reason in STOP_REASONS:
        reasons[reason] = min(MAX_COUNT, reasons.get(reason, 0) + 1)
        files["stop_reason"] = reason
    elif old_files.get("stop_reason") in STOP_REASONS:
        files["stop_reason"] = old_files["stop_reason"]
    if reasons or isinstance(old_files.get("stop_reasons"), dict):
        files["stop_reasons"] = reasons


def apply_pass(report, progress, previous, scope_key, *, now=None):
    files = report.get("software_coverage", {}).get("files")
    if (not files or not files.get("all_local_disks") or not isinstance(progress, dict)
            or not isinstance(progress.get("stamp"), str) or not re.fullmatch(r"[a-f0-9]{64}", progress["stamp"])):
        return
    timestamp = (now or datetime.now(timezone.utc)).isoformat()
    checkpoint = progress.get("next")
    cursor = validated_cursor(checkpoint)
    if cursor is not None and cursor["stamp"] != progress.get("stamp"):
        cursor = None
    if checkpoint is not None and cursor is None:
        files.update(status="partial", limited=True)
    prior = (previous or {}).get("file_walk") or {}
    resumed = (progress.get("resumed") is True and prior.get("scope") == scope_key
               and validated_cursor(prior.get("cursor")) is not None
               and progress.get("stamp") == prior["cursor"]["stamp"])
    if progress.get("resumed") is True and not resumed:
        files.update(status="partial", limited=True)
        cursor = None
    started_at = prior["started_at"] if resumed else timestamp
    files.update(passes=prior["passes"] + 1 if resumed else 1, resumed=resumed, started_at=started_at,
                 observed_at=timestamp, continuation_pending=cursor is not None)
    old_files = previous["software_coverage"]["files"] if resumed else {}
    merge_failures(files, old_files)
    merge_progress_metrics(files, progress, old_files)
    for row in report["software"]:
        if row["kind"] == "file":
            for item in row["evidence"]:
                item["observed_at"] = timestamp
    if resumed:
        for field in COUNTERS:
            files[field] = files.get(field, 0) + old_files.get(field, 0)
        if keep_previous_files(report["software"], previous, started_at) or old_files.get("records_limited"):
            files["records_limited"] = True
        if files.get("errors"):
            files["status"] = "partial"
        if files.get("records_limited"):
            files.update(status="partial", limited=True)
    if cursor is not None:
        files.update(status="partial", limited=True, continuation_directory=cursor["frames"][-1]["path"])
    files["records"] = sum(len(row["evidence"]) for row in report["software"] if row["kind"] == "file")
    report["file_walk"] = {"cursor": cursor, "scope": scope_key, "started_at": started_at, "passes": files["passes"]}
