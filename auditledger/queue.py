import json
import time

from fastapi import HTTPException
from jsonschema import Draft202012Validator
from psycopg.types.json import Jsonb

from .db import ROOT, connect
from .model import canonical, sha256


ENGINE_VERSION = "0.1.0"
LEASE_SECONDS = 20
MAX_ATTEMPTS = 3
TERMINAL = ("completed", "partial", "failed", "cancelled")
REASONS = dict(zip(
    ("condition_met", "condition_not_met", "platform_mismatch", "missing_fact",
     "fact_unavailable", "fact_denied", "collection_error", "rule_disabled"),
    ("detected", "not_detected", "not_applicable", "unknown", "unknown",
     "unknown", "error", "skipped"),
))


def load_pack():
    rules = json.loads((ROOT / "checks/core.json").read_text(encoding="utf-8"))
    schema = json.loads((ROOT / "contracts/checkspec-v1.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(rules)
    ids = set()
    for rule in rules["rules"]:
        if rule["id"] in ids or not rule["fact"].startswith(rule["platforms"][0] + "."):
            raise ValueError("Duplicate rule ID or inconsistent fact platform")
        ids.add(rule["id"])
        expected = rule["expected"]
        if rule["platforms"] == ["windows"] and type(expected) is not bool:
            raise ValueError("Windows checks require a boolean comparison")
        if rule["platforms"] == ["linux"]:
            valid = (0, 1, 2) if rule["fact"] == "linux.aslr" else (0, 1)
            if type(expected) is not int or expected not in valid:
                raise ValueError("Invalid expected Linux value")
    if len(canonical(rules)) > 200 * 1024:
        raise ValueError("Rule pack cannot fit within the worker contract")
    return rules


def lock_asset(db, project, asset_id):
    asset = db.execute("""
        SELECT a.id, p.training FROM assets a JOIN projects p ON p.id = a.project_id
        WHERE a.project_id = %s AND a.id = %s FOR UPDATE OF a
    """, (project, asset_id)).fetchone()
    if asset is None:
        raise HTTPException(404, "Актив не найден")
    if db.execute("""
        SELECT count(*) AS n FROM runs WHERE asset_id = %s
        AND status IN ('queued', 'running', 'cancel_requested')
    """, (asset_id,)).fetchone()["n"] >= 10:
        raise HTTPException(429, "Очередь для этого актива заполнена")
    return asset


def create_run(db, project, user, payload, pack):
    asset = lock_asset(db, project, payload.asset_id)
    if asset["training"] != (payload.snapshot.collector == "synthetic-test/1"):
        raise HTTPException(422, "Снимки для учебных и рабочих проектов загружаются отдельно")
    if not set(payload.disabled) <= {rule["id"] for rule in pack["rules"]}:
        raise HTTPException(422, "Неизвестное правило в списке исключений")
    document = payload.snapshot.model_dump(mode="json")
    snapshot_hash = sha256(canonical(document))
    snapshot = db.execute("""
        SELECT id FROM snapshots WHERE asset_id = %s AND sha256 = %s FOR KEY SHARE
    """, (payload.asset_id, snapshot_hash)).fetchone()
    if snapshot is None:
        snapshot = db.execute("""
            INSERT INTO snapshots(asset_id, submitter, captured_at, sha256, body)
            VALUES (%s, %s, %s, %s, %s) RETURNING id
        """, (payload.asset_id, user, payload.snapshot.captured_at, snapshot_hash, Jsonb(document))).fetchone()
    return enqueue(db, project, user, payload.asset_id, snapshot["id"], pack, payload.disabled)


def reassess(db, project, user, run_id, pack):
    original = db.execute("""
        SELECT asset_id, snapshot_id, status, rule_pack->'disabled' AS disabled
        FROM runs WHERE project_id = %s AND id = %s FOR KEY SHARE
    """, (project, run_id)).fetchone()
    if original is None:
        raise HTTPException(404, "Обследование не найдено")
    if original["status"] not in TERMINAL:
        raise HTTPException(409, "Дождитесь завершения исходного запуска")
    lock_asset(db, project, original["asset_id"])
    disabled = set(original["disabled"]) & {rule["id"] for rule in pack["rules"]}
    return enqueue(db, project, user, original["asset_id"], original["snapshot_id"], pack, disabled, origin=run_id)


def enqueue(db, project, user, asset_id, snapshot_id, pack, disabled, *, origin=None):
    bound_pack = {**pack, "disabled": sorted(set(disabled))}
    revisions = {r["name"]: str(r["active_revision"]) if r["active_revision"] else None
                 for r in db.execute("SELECT name, active_revision FROM catalog_sources")}
    operation = "reassessment" if origin else "assessment"
    run = db.execute("""
        INSERT INTO runs(project_id, asset_id, snapshot_id, submitter, engine_version,
                         rule_pack, rule_sha256, source_revisions, operation, origin_run_id)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id, status, operation
    """, (project, asset_id, snapshot_id, user, ENGINE_VERSION, Jsonb(bound_pack),
          sha256(canonical(bound_pack)), Jsonb(revisions), operation, origin)).fetchone()
    db.execute("INSERT INTO tasks(run_id) VALUES (%s)", (run["id"],))
    db.execute("""
        INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES (%s, %s, %s, %s)
    """, (project, user, operation + "_created", run["id"]))
    return run


def lease(db, worker):
    row = db.execute("""
        SELECT r.id, r.rule_pack, s.body AS snapshot FROM runs r
        JOIN tasks t ON t.run_id = r.id JOIN snapshots s ON s.id = r.snapshot_id
        WHERE r.status = 'queued' AND r.engine_version = %s
        ORDER BY r.created_at, r.id LIMIT 1 FOR UPDATE OF r, t SKIP LOCKED
    """, (ENGINE_VERSION,)).fetchone()
    if not row:
        return None
    token = db.execute("""
        UPDATE tasks SET attempt = attempt + 1, worker = %s,
            lease_until = clock_timestamp() + make_interval(secs => %s) WHERE run_id = %s RETURNING attempt
    """, (worker, LEASE_SECONDS, row["id"])).fetchone()["attempt"]
    db.execute("INSERT INTO attempts(run_id, fencing_token, worker) VALUES (%s, %s, %s)",
               (row["id"], token, worker))
    db.execute("UPDATE runs SET status = 'running' WHERE id = %s", (row["id"],))
    return {"protocol": 1, "engine_version": ENGINE_VERSION, "run_id": row["id"],
            "fencing_token": token, "rules": row["rule_pack"]["rules"],
            "disabled": row["rule_pack"]["disabled"], "snapshot": row["snapshot"]}


def locked_run(db, run_id):
    return db.execute("""
        SELECT r.status, r.rule_pack, s.body AS snapshot, t.attempt, t.worker,
            t.lease_until > clock_timestamp() AS lease_valid, a.state AS attempt_state,
            a.result_hash, a.worker AS attempt_worker
        FROM runs r JOIN tasks t ON t.run_id = r.id JOIN snapshots s ON s.id = r.snapshot_id
        LEFT JOIN attempts a ON a.run_id = t.run_id AND a.fencing_token = t.attempt
        WHERE r.id = %s FOR UPDATE OF r, t
    """, (run_id,)).fetchone()


def check_owner(row, call):
    if not row or row["attempt"] != call.fencing_token or row["attempt_worker"] != call.worker:
        raise HTTPException(409, "Устаревшая аренда задания")


def active_lease(row):
    if not row["lease_valid"] or row["status"] not in ("running", "cancel_requested"):
        raise HTTPException(409, "Истёкшая или завершённая аренда задания")


def heartbeat(db, run_id, call):
    row = locked_run(db, run_id)
    check_owner(row, call)
    active_lease(row)
    db.execute("UPDATE tasks SET lease_until = clock_timestamp() + make_interval(secs => %s) WHERE run_id = %s",
               (LEASE_SECONDS, run_id))
    return {"cancel": row["status"] == "cancel_requested"}


def finish(db, run_id, token, status, state, result_hash=None):
    db.execute("UPDATE runs SET status = %s, completed_at = now() WHERE id = %s", (status, run_id))
    db.execute("UPDATE tasks SET worker = NULL, lease_until = NULL WHERE run_id = %s", (run_id,))
    if token:
        db.execute("""
            UPDATE attempts SET state = %s, completed_at = now(), result_hash = %s
            WHERE run_id = %s AND fencing_token = %s
        """, (state, result_hash, run_id, token))


def expected_result_reason(rule, platform, fact, disabled):
    if rule["id"] in disabled:
        return "rule_disabled"
    if platform not in rule["platforms"]:
        return "platform_mismatch"
    if fact is None:
        return "missing_fact"
    if fact["state"] == "denied":
        return "fact_denied"
    if fact["state"] == "unavailable":
        return "fact_unavailable"
    if fact["state"] != "observed" or type(fact["value"]) is not type(rule["expected"]):
        return "collection_error"
    equal = fact["value"] == rule["expected"]
    matched = equal if rule["operator"] == "equal" else not equal
    return "condition_met" if matched else "condition_not_met"


def complete(db, run_id, call):
    row = locked_run(db, run_id)
    check_owner(row, call)
    evaluations = [result.model_dump() for result in sorted(call.results, key=lambda r: r.rule_id)]
    digest = sha256(canonical(evaluations))
    if row["attempt_state"] in ("completed", "cancelled") and row["result_hash"] == digest:
        return {"status": row["status"]}
    active_lease(row)
    snapshot, pack = row["snapshot"], row["rule_pack"]
    rules = {rule["id"]: rule for rule in pack["rules"]}
    disabled = set(pack["disabled"])
    ids = {result["rule_id"] for result in evaluations}
    cancelling = row["status"] == "cancel_requested"
    if len(ids) != len(evaluations) or not ids <= rules.keys() or (not cancelling and ids != rules.keys()):
        raise HTTPException(422, "Неполный или недопустимый набор результатов")
    for result in evaluations:
        status, reason = result["status"], result["reason"]
        if REASONS[reason] != status:
            raise HTTPException(422, "Причина не соответствует статусу")
        rule_id = result["rule_id"]
        rule = rules[rule_id]
        fact = snapshot["facts"].get(rule["fact"])
        if reason != expected_result_reason(rule, snapshot["platform"], fact, disabled):
            raise HTTPException(422, "Результат исполнителя расходится с сохранёнными фактами или правилом.")
        evidenced = status in ("detected", "not_detected")
        actual = fact["value"] if evidenced else None
        confidence = None
        if evidenced:
            confidence = "synthetic" if snapshot["collector"] == "synthetic-test/1" else "observed"
        db.execute("""
            INSERT INTO results VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (run_id, rule_id, rule["version"], status, confidence,
              rule["severity"], reason, Jsonb(actual), Jsonb(rule["expected"])))
        if evidenced:
            fragment = {"fact": rule["fact"], "value": actual}
            db.execute("""
                INSERT INTO evidence VALUES (%s, %s, %s, %s, %s, %s, %s, false)
            """, (run_id, rule_id, snapshot["collector"], "local_snapshot",
                  snapshot["captured_at"], sha256(canonical(fragment)), Jsonb(fragment)))
    status = "cancelled" if cancelling else "completed"
    if not cancelling and any(result["status"] in ("unknown", "error") for result in evaluations):
        status = "partial"
    finish(db, run_id, call.fencing_token, status, "cancelled" if cancelling else "completed", digest)
    return {"status": status}


def cancel(db, run_id, project, user):
    row = db.execute("SELECT status FROM runs WHERE id = %s AND project_id = %s FOR UPDATE",
                     (run_id, project)).fetchone()
    if row is None:
        raise HTTPException(404, "Обследование не найдено")
    status = row["status"]
    if status == "queued":
        finish(db, run_id, None, "cancelled", "cancelled")
        status = "cancelled"
    elif status == "running":
        db.execute("UPDATE runs SET status = 'cancel_requested' WHERE id = %s", (run_id,))
        status = "cancel_requested"
    else:
        return {"status": status}
    db.execute("""
        INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES (%s, %s, 'run_cancel', %s)
    """, (project, user, run_id))
    return {"status": status}


def tick(db):
    if not db.execute("SELECT pg_try_advisory_xact_lock(80477102) AS held").fetchone()["held"]:
        return 0
    rows = db.execute("""
        SELECT r.id, r.status, t.attempt FROM runs r JOIN tasks t ON r.id = t.run_id
        WHERE t.lease_until <= now() ORDER BY t.lease_until
        LIMIT 100 FOR UPDATE OF r, t SKIP LOCKED
    """).fetchall()
    for row in rows:
        run_id, attempt = row["id"], row["attempt"]
        if row["status"] == "cancel_requested":
            finish(db, run_id, attempt, "cancelled", "expired")
        elif attempt >= MAX_ATTEMPTS:
            finish(db, run_id, attempt, "failed", "expired")
        else:
            finish(db, run_id, attempt, "queued", "expired")
            db.execute("UPDATE runs SET completed_at = NULL WHERE id = %s", (run_id,))
    db.execute("DELETE FROM sessions WHERE expires_at <= now()")
    db.execute("DELETE FROM login_limits WHERE window_start < now() - interval '1 hour'")
    return len(rows)


def schedule():
    import logging

    import psycopg

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("auditledger.scheduler")
    while True:
        try:
            with connect() as db:
                recovered = tick(db)
            if recovered:
                logger.info("Recovered %d expired leases", recovered)
        except (psycopg.Error, OSError) as exc:
            logger.warning("Database operation failed (%s)", type(exc).__name__)
        time.sleep(2)
