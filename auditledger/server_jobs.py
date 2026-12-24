"""Выполняет сохраняемые задачи оценки защищённости проектов и запросы на обслуживание сервера."""

import logging
import time
from datetime import datetime, timezone

from fastapi import HTTPException
from psycopg import Error
from psycopg.types.json import Jsonb

from . import auth, coverage, folder_snapshots, managed_inventory, node_sources
from .db import DatabaseUnavailable, connect
from .sources.base import CatalogError


MODES = {"inventory": "Сводка сети", "signed_exports": "Приём подписанных выгрузок",
         "pipeline": "Оценка подписанных выгрузок", "managed_inventory": "Аудит"}
LABELS = {"queued": "В очереди", "running": "Выполняется", "completed": "Завершено",
          "failed": "Ошибка", "cancelled": "Отменено"}
LOG = logging.getLogger(__name__)
PROJECT_SLOTS = (1, 2)
PROJECT_QUEUE_LOCK = 80477109
MAINTENANCE_LOCK = 80477110
PROJECT_CLAIM_LOCK = 80477111
WORKER_SLOT_NAMESPACE = 80477112
INTERRUPTED = "Сервер остановился во время выполнения. Задание можно запустить повторно."


def enqueue(db, kind, user_id, *, project_id=None, task_id=None, payload=None):
    if kind == "task" and not db.execute("""
        SELECT 1 FROM project_tasks WHERE project_id = %s AND id = %s AND deleted_at IS NULL FOR SHARE
    """, (project_id, task_id)).fetchone():
        return None
    if kind == "task" and payload is None:
        payload = db.execute("""
            SELECT t.name, t.scope, t.window_policy, t.exclusive, t.after_task_id::text AS after_task_id,
                   coalesce(p.mode, t.mode) AS mode, coalesce(p.platform, t.platform) AS platform,
                   coalesce(p.parallelism, t.parallelism) AS parallelism,
                   p.id::text AS profile_id, p.name AS profile_name, t.inventory_group,
                   t.export_directory, t.export_format,
                   CASE WHEN rt.id IS NOT NULL THEN jsonb_build_object('id', rt.id, 'name', rt.name,
                        'severities', rt.severities, 'sections', rt.sections) END AS report_template
            FROM project_tasks t LEFT JOIN assessment_profiles p ON p.id = t.assessment_profile_id
            LEFT JOIN project_report_templates rt ON rt.project_id = t.project_id AND rt.id = t.report_template_id
            WHERE t.project_id = %s AND t.id = %s
        """, (project_id, task_id)).fetchone()
        if payload and payload["mode"] == "managed_inventory":
            try:
                group = managed_inventory.groups_for(project_id, connection=db).get(payload["inventory_group"])
            except CatalogError:
                group = None
            payload["inventory_group_sha256"] = managed_inventory.group_fingerprint(group) if group else None
    return db.execute("""
        INSERT INTO server_operations(kind, project_id, task_id, requested_by, payload)
        VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id
    """, (kind, project_id, task_id, user_id, Jsonb(payload or {}))).fetchone()


def queue_due(db):
    # Последующие повторяющиеся запуски могут объединяться с активным. Явно заданный первый запуск остаётся подлежащим постановке в очередь.
    due = db.execute("""
        SELECT t.id, t.project_id, t.scheduled_by, t.interval_minutes, t.scheduled_start,
               m.role = 'administrator' AND u.disabled_at IS NULL AND NOT u.must_change_password AS allowed
        FROM project_tasks t
        JOIN users u ON u.id = t.scheduled_by
        LEFT JOIN memberships m ON m.project_id = t.project_id AND m.user_id = t.scheduled_by
        WHERE t.next_at <= now() AND t.deleted_at IS NULL
          AND ((t.interval_minutes > 0 AND t.scheduled_start IS NULL) OR NOT EXISTS (
              SELECT 1 FROM server_operations o WHERE o.task_id = t.id AND o.status IN ('queued', 'running')
          ))
        ORDER BY t.next_at, t.id LIMIT 40 FOR UPDATE OF t SKIP LOCKED
    """).fetchall()
    for task in due:
        if task["allowed"]:
            inserted = enqueue(db, "task", task["scheduled_by"], project_id=task["project_id"], task_id=task["id"])
            if not inserted and (not task["interval_minutes"] or task["scheduled_start"] is not None):
                continue
        db.execute("""
            UPDATE project_tasks SET scheduled_start = CASE WHEN %s THEN NULL ELSE scheduled_start END,
                                     next_at = now() + make_interval(mins => %s) WHERE id = %s
        """, (bool(task["allowed"]), (task["interval_minutes"] or None) if task["allowed"] else None, task["id"]))


def pipeline_stages(outcomes, expected):
    received = sum(bool(item["link"]) for item in outcomes)
    return {"expected": expected, "processed": len(outcomes), "imported": sum(item["imported"] for item in outcomes),
            "evaluated": sum(item["evaluated"] for item in outcomes),
            "accepted_from_collector": sum(item["origin"] == "oval-results" and bool(item["link"])
                                           for item in outcomes),
            "reports": received, "failed": len(outcomes) - received}


def pin_catalog_revisions(operation_id, progress):
    from .app import active_catalog_revisions

    with connect() as db:
        revisions = active_catalog_revisions(db)
        updated = db.execute("""
            UPDATE server_operations SET result = %s WHERE id = %s AND status = 'running'
        """, (Jsonb({**progress, "catalogs": revisions}), operation_id)).rowcount
        if not updated:
            raise CatalogError("Этот запуск уже завершён.")
    return revisions


def project_result(operation, actor):
    from .app import collect_node_reports

    project_id = operation["project_id"]
    with connect() as db:
        auth.access(db, actor, project_id, ("administrator",))
        task = operation["payload"] or db.execute(
            "SELECT * FROM project_tasks WHERE id = %s", (operation["task_id"],)).fetchone()
        if not task:
            raise CatalogError("Задание удалено.")
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]

    if task["mode"] == "managed_inventory":
        if training:
            raise CatalogError("Для сетевой инвентаризации выберите рабочий проект.")
        return managed_inventory.project_result(operation, actor, task)
    if task["mode"] == "managed_reassessment":
        if training:
            raise CatalogError("Для пересчёта выберите рабочий проект.")
        return managed_inventory.reassessment_result(operation, actor, task["origin_snapshot_id"])

    outcomes, warnings, sources = [], [], []
    revisions = None
    try:
        sources, warnings = node_sources.discover_for(project_id)
    except node_sources.SourceError as exc:
        if task["mode"] != "inventory":
            raise
        warnings.append(str(exc))
    if task["mode"] != "inventory":
        if training:
            raise CatalogError("Для приёма выгрузок выберите рабочий проект.")
        configured = sources
        if task["scope"]:
            configured = node_sources.select_range(configured, task["scope"])
        sources = [source for source in configured if source.collector_keys and
                   (task["platform"] == "any" or source.platform == task["platform"])]
        if not sources:
            raise CatalogError("В выбранной области нет настроенных источников с ключами проверки подписи.")
        if len(sources) > 128:
            raise CatalogError("В задании больше 128 источников. Уточните диапазон.")
        pipeline = operation["id"] if task["mode"] == "pipeline" else None
        if pipeline is None:
            sources = [source for source in sources if source.format != folder_snapshots.FORMAT]
            if not sources:
                raise CatalogError("Для оценки снимков Windows выберите «Оценка подписанных выгрузок».")
        if pipeline:
            revisions = pin_catalog_revisions(pipeline, {"expected": len(sources)})
        outcomes = collect_node_reports(project_id, actor, sources, administrator_only=True,
                                        parallelism=task["parallelism"], operation_id=pipeline,
                                        catalog_revisions=revisions)

    with connect() as db:
        auth.access(db, actor, project_id, ("administrator",))
        settings = db.execute("SELECT * FROM network_coverage_settings WHERE project_id = %s",
                              (project_id,)).fetchone() or coverage.DEFAULTS
        feeds = db.execute("""
            SELECT kind, label, hosts, imported_at FROM network_inventory_feeds WHERE project_id = %s
        """, (project_id,)).fetchall()
        attempts = db.execute("""
            SELECT source_key, asset, source_name, status, message, attempted_at
            FROM node_read_outcomes WHERE project_id = %s
        """, (project_id,)).fetchall()
        reports = coverage.latest_reports(db, project_id)
        observations = coverage.latest_observations(db, project_id)
    rows, counts, size = coverage.evaluate({**settings, "scope": task["scope"]},
                                          observations, feeds, sources, attempts, reports,
                                          now=datetime.now(timezone.utc))
    result = {"known": len(rows), "counts": dict(counts), "range_size": size,
            "samples": [{"asset": row["asset"], "status": row["status"]} for row in rows[:100]],
            "node_states": {row["asset"]: row["status"] for row in rows[:20_000]},
            "outcomes": outcomes, "warnings": warnings,
            "received": sum(bool(item["link"]) for item in outcomes)}
    if task["mode"] == "pipeline":
        result["stages"] = pipeline_stages(outcomes, len(sources))
        result["catalogs"] = revisions
    return result


def execute(operation):
    with connect() as db:
        actor = db.execute("""
            SELECT id, server_admin FROM users
            WHERE id = %s AND disabled_at IS NULL AND NOT must_change_password
        """, (operation["requested_by"],)).fetchone()
    if not actor:
        raise CatalogError("Учётная запись недоступна.")
    if operation["kind"] == "task":
        return project_result(operation, actor)
    if operation["kind"] == "snapshot-folder":
        from .app import collect_node_reports, node_report_access

        # При выполнении повторно проверять инициатора и сбор. Запрос в очереди
        # хранит только ID, поэтому отозванные доступ или доверие не могут попасть в более поздний запуск.
        project = operation["project_id"]
        selection = operation["payload"]
        with connect() as db:
            node_report_access(db, actor, project)
            auth.access(db, actor, project, ("administrator",))
        manifest = node_sources.read_manifest()
        if not any(group.project_id == project and group.id == selection["folder"] and group.collector_keys
                   for group in manifest.collections):
            raise CatalogError("Настроенная папка с ключами доверия недоступна.")
        sources, warnings = node_sources.discover_for(project, manifest=manifest, folder_id=selection["folder"],
                                                     folders_only=True)
        if selection.get("source"):
            sources = [item for item in sources if item.id == selection["source"]]
        if not sources:
            raise CatalogError(warnings[0] if warnings else "В папке нет подходящих снимков.")
        if len(sources) > folder_snapshots.MAX_BATCH:
            raise CatalogError(f"За один запуск доступно до {folder_snapshots.MAX_BATCH} файлов. Выберите один снимок.")
        progress = {"outcomes": [], "warnings": warnings, "stages": pipeline_stages([], len(sources))}
        revisions = pin_catalog_revisions(operation["id"], progress)
        outcomes = collect_node_reports(project, actor, sources, administrator_only=True,
                                        operation_id=operation["id"], catalog_revisions=revisions)
        return {"outcomes": outcomes, "warnings": warnings, "stages": pipeline_stages(outcomes, len(sources)),
                "catalogs": revisions}
    if not actor["server_admin"]:
        raise CatalogError("Для обновления требуется администратор сервера.")
    from .maintenance import apply_operation

    return apply_operation(operation["kind"], operation["payload"])


def claim_project(db):
    # Устаревший планировщик удерживает эту же блокировку в монопольном режиме на протяжении всей операции.
    if not db.execute("SELECT pg_try_advisory_lock_shared(%s) AS held", (PROJECT_QUEUE_LOCK,)).fetchone()["held"]:
        return None
    for slot in PROJECT_SLOTS:
        if db.execute("SELECT pg_try_advisory_lock(%s, %s) AS held",
                      (WORKER_SLOT_NAMESPACE, slot)).fetchone()["held"]:
            break
    else:
        return None

    with db.transaction():
        db.execute("SELECT pg_advisory_xact_lock(%s)", (PROJECT_CLAIM_LOCK,))
        # Активный рабочий процесс удерживает свой слот на том же соединении до сохранения результата.
        db.execute("""
            UPDATE server_operations
            SET status = CASE WHEN kind = 'task' AND payload->>'mode' = 'managed_inventory'
                              THEN 'queued' ELSE 'failed' END,
                finished_at = CASE WHEN kind = 'task' AND payload->>'mode' = 'managed_inventory'
                                   THEN NULL ELSE now() END,
                error = CASE WHEN kind = 'task' AND payload->>'mode' = 'managed_inventory'
                             THEN NULL ELSE %s END,
                worker_slot = NULL
            WHERE kind IN ('task', 'snapshot-folder') AND status = 'running' AND (
                (worker_slot IS NULL AND NOT (kind = 'task' AND coalesce(payload->>'mode', '') = 'managed_inventory'))
                OR (worker_slot IS NOT NULL AND pg_try_advisory_xact_lock(%s, worker_slot::integer))
            )
        """, (INTERRUPTED, WORKER_SLOT_NAMESPACE))
        queue_due(db)
        return db.execute("""
            WITH next_job AS (
                SELECT q.id, coalesce(q.payload->>'exclusive' = 'true', false) AS exclusive
                FROM server_operations q LEFT JOIN project_tasks t ON t.id = q.task_id
                WHERE q.kind IN ('task', 'snapshot-folder') AND q.status = 'queued'
                  AND (q.kind = 'snapshot-folder' OR (
                      audit_task_window_open(coalesce(q.payload->'window_policy', t.window_policy), clock_timestamp())
                      AND audit_task_dependency_ready(q.project_id, q.payload->>'after_task_id')))
                  AND NOT EXISTS (
                      SELECT FROM server_operations active
                      WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
                        AND active.payload->>'exclusive' = 'true'
                  )
                  AND (NOT coalesce(q.payload->>'exclusive' = 'true', false) OR NOT EXISTS (
                      SELECT FROM server_operations active
                      WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
                  ))
                ORDER BY q.created_at, q.id LIMIT 1 FOR UPDATE OF q SKIP LOCKED
            )
            UPDATE server_operations AS q SET status = 'running', started_at = clock_timestamp(), worker_slot = %s
            FROM next_job
            WHERE q.id = next_job.id AND (NOT next_job.exclusive OR NOT EXISTS (
                SELECT FROM server_operations active WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
            ))
            RETURNING q.*
        """, (slot,)).fetchone()


def claim_maintenance(db):
    if not db.execute("SELECT pg_try_advisory_lock(%s) AS held", (MAINTENANCE_LOCK,)).fetchone()["held"]:
        return None
    with db.transaction():
        db.execute("""
            UPDATE server_operations SET status = 'failed', finished_at = now(), error = %s
            WHERE project_id IS NULL AND status = 'running'
        """, (INTERRUPTED,))
        return db.execute("""
            UPDATE server_operations SET status = 'running', started_at = now()
            WHERE id = (
                SELECT id FROM server_operations WHERE status = 'queued' AND project_id IS NULL
                ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
            )
            RETURNING *
        """).fetchone()


def process_next(*, maintenance=False):
    with connect(autocommit=True) as db:
        item = claim_maintenance(db) if maintenance else claim_project(db)
        if not item:
            return False
        result, error = None, None
        try:
            result = execute(item)
        except (CatalogError, node_sources.SourceError) as exc:
            error = str(exc)
        except HTTPException as exc:
            error = str(exc.detail)
        except Exception:
            LOG.exception("Server operation %s failed", item["id"])
            error = "Внутренняя ошибка. Подробности в журнале сервера."
        finished = datetime.now(timezone.utc)
        if result is not None and item["kind"] == "task" and item["payload"].get("export_directory"):
            from . import task_reports

            try:
                result["report_export"] = task_reports.save(db, {**item, "result": result, "finished_at": finished},
                    item["payload"]["export_directory"], item["payload"]["export_format"])
            except (CatalogError, HTTPException) as exc:
                result["report_export"] = {"status": "failed", "message": str(getattr(exc, "detail", exc))}
            except Exception:
                LOG.exception("Automatic report export failed for operation %s", item["id"])
                result["report_export"] = {"status": "failed", "message": "Проверьте каталог и журнал сервера."}
        db.execute("""
            UPDATE server_operations
            SET status = %s, finished_at = %s, result = coalesce(%s, result), error = %s, worker_slot = NULL
            WHERE id = %s AND status = 'running'
        """, ("failed" if error else "completed", finished, Jsonb(result) if result is not None else None,
              error[:1000] if error else None, item["id"]))
        return True


def serve(*, maintenance=False):
    disconnected = False
    while True:
        try:
            processed = process_next(maintenance=maintenance)
            if disconnected:
                LOG.info("Server operation queue connected to PostgreSQL again")
                disconnected = False
            if processed:
                continue
        except DatabaseUnavailable:
            if not disconnected:
                LOG.warning("Server operation queue is waiting for PostgreSQL")
                disconnected = True
        except (Error, OSError):
            LOG.exception("Server operation queue unavailable")
        time.sleep(2)
