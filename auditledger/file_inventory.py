"""Server-side continuation and per-pass provenance for Windows file inventory."""

from datetime import datetime, timedelta, timezone
from ntpath import basename, dirname, normcase, splitdrive
import re

from . import snapshot_storage
from .sources.base import CatalogError


MAX_AGE = timedelta(days=7)
MAX_FILE_EVIDENCE = 12_000
COUNTERS = ("files_seen", "directories_seen", "binaries_seen", "reparse_skipped", "errors", "access_denied")
NAME = re.compile(r'[^\\/:*?"<>|\x00-\x1f\x7f]{1,255}\Z')
DEVICE = re.compile(r"(?i)^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)")


def local_name(value):
    return isinstance(value, str) and NAME.fullmatch(value) and value[-1] not in " ." and not DEVICE.match(value)


def local_path(value):
    if not isinstance(value, str) or len(value) > 384:
        return False
    drive, path = splitdrive(value)
    return (re.fullmatch(r"[A-Za-z]:", drive) and path.startswith("\\")
            and (path == "\\" or all(local_name(part) for part in path[1:].split("\\"))))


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
        # An unusable checkpoint cannot prevent a new authorized inspection.
        return None
    return None


def file_identity(row):
    return tuple(row.get(field, "").casefold() for field in ("name", "version", "vendor"))


def keep_previous_files(software, previous, started_at):
    current_paths = {normcase(item["reference"]) for row in software if row["kind"] == "file"
                     for item in row["evidence"]}
    evidence_count = len(current_paths)
    rows = {file_identity(row): row for row in software if row["kind"] == "file"}
    for old in previous.get("software", []):
        if old.get("kind") != "file":
            continue
        for item in old["evidence"]:
            path = item["reference"]
            if not local_path(path) or normcase(path) in current_paths:
                continue
            if evidence_count >= MAX_FILE_EVIDENCE:
                return True
            target = rows.get(file_identity(old))
            if target is None:
                target = {**old, "evidence": []}
                rows[file_identity(old)] = target
                software.append(target)
            target["evidence"].append({**item, "observed_at": item.get("observed_at") or started_at,
                                       "previous_pass": True})
            current_paths.add(normcase(path))
            evidence_count += 1
    return False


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
    for row in report["software"]:
        if row["kind"] == "file":
            for item in row["evidence"]:
                item["observed_at"] = timestamp
    if resumed:
        old_files = previous["software_coverage"]["files"]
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
