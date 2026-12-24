"""Отслеживает сроки по сопоставимым оценкам инвентаризации только для чтения."""

from datetime import datetime, timezone

from fastapi import HTTPException
from psycopg.types.json import Jsonb

from . import auth


STATUS_LABELS = {
    "open": "Подтверждено", "awaiting": "Ожидает переоценки", "persistent": "Сохраняется",
    "verified": "Устранение подтверждено", "inconclusive": "Недостаточно данных",
}
IDENTITY = ("vendor", "product", "platform", "distribution", "origin", "package_name", "package_collection")


def checks(report, reference):
    for check, result in zip(report["inventory"].get("checks", ()), report["results"], strict=True):
        if result["reference"] == reference:
            yield check, result


def matches(baseline, new):
    return baseline.get("rule") == new.get("rule") and all(
        (baseline["product"].get(key) or "").casefold() == (new["product"].get(key) or "").casefold()
        for key in IDENTITY
    )


def state(row, reference, today):
    if row["id"] == row["baseline_report_id"]:
        status = "awaiting"
    elif datetime.fromisoformat(row["inventory"]["captured_at"]) <= datetime.fromisoformat(
        row["baseline_inventory"]["captured_at"]
    ):
        status = "inconclusive"
    else:
        original = {"inventory": row["baseline_inventory"], "results": row["baseline_results"]}
        confirmed = [check for check, result in checks(original, reference) if result["status"] == "affected"]
        evaluated = list(checks(row, reference))
        outcomes = [{result["status"] for check, result in evaluated if matches(initial, check)}
                    for initial in confirmed]
        if any("affected" in statuses for statuses in outcomes):
            status = "persistent"
        elif (row["inventory"].get("completeness") == "complete" and outcomes
              and all(statuses == {"unaffected"} for statuses in outcomes)):
            status = "verified"
        else:
            status = "inconclusive"
    return status, status != "verified" and row["due_date"] < today


def evidence(db, user_id, revision, reference):
    rows = db.execute("""
        WITH latest AS (
            SELECT DISTINCT ON (r.project_id, r.asset) r.*, p.name AS project_name, m.role
            FROM memberships m
            JOIN users u ON u.id = m.user_id AND u.disabled_at IS NULL AND NOT u.must_change_password
            JOIN projects p ON p.id = m.project_id AND NOT p.training
            JOIN applicability_reports r ON r.project_id = p.id AND r.inventory->>'method' <> 'synthetic'
            WHERE m.user_id = %s
            ORDER BY r.project_id, r.asset, r.created_at DESC, r.id DESC
        )
        SELECT
            r.id, r.project_id, r.asset, r.created_at, r.inventory, r.results, r.project_name,
            r.role, t.id AS tracking_id, t.due_date, t.note, t.baseline_report_id,
            b.inventory AS baseline_inventory, b.results AS baseline_results
        FROM latest r
        LEFT JOIN remediation_tracking t ON (t.project_id, t.asset, t.reference) = (r.project_id, r.asset, %s)
        LEFT JOIN applicability_reports b ON b.id = t.baseline_report_id
        WHERE t.id IS NOT NULL OR r.results @> %s::jsonb
        ORDER BY r.project_id, r.asset, r.created_at DESC, r.id DESC LIMIT 201
    """, (user_id, reference, confirmation(revision, reference))).fetchall()
    today = datetime.now(timezone.utc).date()
    for row in rows:
        if row["tracking_id"]:
            row["status"], row["overdue"] = state(row, reference, today)
        else:
            row["status"], row["overdue"] = "open", False
        row["can_write"] = row["role"] in auth.WRITERS
    return rows


def project_deadlines(db, project_id, cursor, limit=60):
    rows = db.execute("""
        SELECT r.id, r.created_at, r.inventory, r.results,
            t.id AS tracking_id, t.asset, t.reference, t.due_date, t.note, t.baseline_report_id,
            b.inventory AS baseline_inventory, b.results AS baseline_results
        FROM remediation_tracking t
        JOIN applicability_reports b ON b.id = t.baseline_report_id
        JOIN LATERAL (
            SELECT id, created_at, inventory, results FROM applicability_reports
            WHERE (project_id, asset) = (t.project_id, t.asset) AND inventory->>'method' <> 'synthetic'
            ORDER BY created_at DESC, id DESC LIMIT 1
        ) r ON true
        WHERE t.project_id = %s AND (t.due_date, t.id) > (%s, %s)
        ORDER BY t.due_date, t.id LIMIT %s
    """, (project_id, *cursor, limit + 1)).fetchall()
    today = datetime.now(timezone.utc).date()
    for row in rows[:limit]:
        row["status"], row["overdue"] = state(row, row["reference"], today)
        row["revision"] = next(
            (result["catalog"]["revision"] for result in row["baseline_results"]
             if result["reference"] == row["reference"] and result["status"] == "affected" and result.get("catalog")),
            None,
        )
    more = (rows[limit - 1]["due_date"], rows[limit - 1]["tracking_id"]) if len(rows) > limit else None
    return rows[:limit], more


def confirmation(revision, reference):
    # Принадлежность источника проверяется при загрузке записи. ID ревизий глобальны.
    return Jsonb([{"reference": reference, "status": "affected", "catalog": {"revision": str(revision)}}])


def save(db, user, project_id, name, revision, reference, report_id, due, note):
    auth.access(db, user, project_id, auth.WRITERS)
    db.execute("SELECT id FROM projects WHERE id = %s FOR NO KEY UPDATE", (project_id,)).fetchone()
    record = db.execute("""
        SELECT FROM catalog_records r JOIN catalog_revisions v ON r.revision_id = v.id
        WHERE v.source = %s AND v.id = %s AND r.external_id = %s
    """, (name, revision, reference)).fetchone()
    if record is None:
        raise HTTPException(404, "Запись не найдена")
    row = db.execute("""
        SELECT r.asset, r.results @> %s::jsonb AS confirmed
        FROM applicability_reports r JOIN projects p ON p.id = r.project_id AND NOT p.training
        WHERE r.project_id = %s AND r.id = %s AND r.inventory->>'method' <> 'synthetic'
        AND NOT EXISTS (
            SELECT FROM applicability_reports n
            WHERE (n.project_id, n.asset) = (r.project_id, r.asset)
              AND n.inventory->>'method' <> 'synthetic' AND (n.created_at, n.id) > (r.created_at, r.id)
        )
    """, (confirmation(revision, reference), project_id, report_id)).fetchone()
    if row is None:
        raise HTTPException(409, "Обновите карточку. Последний отчёт по узлу изменился.")
    existing = db.execute("""
        SELECT id, baseline_report_id FROM remediation_tracking WHERE project_id = %s AND asset = %s AND reference = %s
    """, (project_id, row["asset"], reference)).fetchone()
    if not existing and not row["confirmed"]:
        raise HTTPException(409, "Для постановки срока нужна подтверждённая находка в последнем отчёте.")
    tracked = db.execute("""
        INSERT INTO remediation_tracking(project_id, asset, reference, baseline_report_id, due_date, note)
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (project_id, asset, reference) DO UPDATE
        SET due_date = excluded.due_date, note = excluded.note, updated_at = now()
        RETURNING id
    """, (project_id, row["asset"], reference, existing["baseline_report_id"] if existing else report_id,
          due, note)).fetchone()
    db.execute("""
        INSERT INTO audit_events(project_id, user_id, event, object_id)
        VALUES (%s, %s, 'remediation_deadline_saved', %s)
    """, (project_id, user["id"], tracked["id"]))
