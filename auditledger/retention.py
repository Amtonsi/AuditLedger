"""Применяет общесерверную политику хранения к записям PostgreSQL с истёкшим сроком хранения."""

import logging
import time
from dataclasses import dataclass

from psycopg import Error, sql
from psycopg.types.json import Jsonb

from .db import connect


MAX_DAYS = 36_500
BATCH_SIZE = 200
PREVIEW_LIMIT = 10_000
LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class Target:
    table: str
    label: str
    age: str = "t.created_at"
    condition: str = "true"


RUNS = Target("runs", "Локальные обследования", "coalesce(t.completed_at, t.created_at)", """
    t.status IN ('completed', 'partial', 'failed', 'cancelled')
    AND NOT EXISTS (SELECT FROM runs r WHERE r.origin_run_id = t.id)
""")


def keep_linked_report(route):
    link = f"'/projects/' || t.project_id::text || '/network/{route}?report_id=' || t.id::text"
    return f"""NOT EXISTS (
        SELECT FROM server_operations o
        WHERE o.project_id = t.project_id
          AND (o.status = 'running' OR o.finished_at >= now() - make_interval(days => %s))
          AND (o.result->'outcomes' @> jsonb_build_array(jsonb_build_object('link', {link})) OR EXISTS (
              SELECT FROM project_task_receipts r WHERE r.operation_id = o.id AND r.outcome->>'link' = {link}
          ))
    )"""


TARGETS = (
    Target("segmentation_reports", "Оценка сегментации"),
    Target("network_observations", "Сетевые наблюдения", condition="""
        NOT EXISTS (SELECT FROM segmentation_reports r WHERE r.observation_id = t.id)
    """),
    Target("network_baselines", "История эталонов", condition="""
        t.id <> (SELECT b.id FROM network_baselines b WHERE b.project_id = t.project_id
                 ORDER BY b.created_at DESC, b.id DESC LIMIT 1)
    """),
    Target("network_inventory_feeds", "Импорт AD, DHCP и CMDB", "t.imported_at"),
    Target("node_read_outcomes", "История чтения источников", "t.attempted_at"),
    Target("project_exchange_reports", "Консолидированные отчёты", "t.imported_at"),
    Target("oval_reports", "Отчёты OVAL", condition=keep_linked_report("node-reports")),
    Target("applicability_reports", "Оценки применимости", condition="""
        NOT EXISTS (SELECT FROM remediation_tracking r WHERE r.baseline_report_id = t.id)
        AND """ + keep_linked_report("applicability")),
    Target("managed_inventory_snapshots", "Снимки инвентаризации", "t.captured_at", """
        NOT EXISTS (SELECT FROM managed_inventory_snapshots s WHERE s.origin_snapshot_id = t.id)
        AND NOT EXISTS (
            SELECT FROM server_operations o WHERE o.project_id = t.project_id
            AND o.id = t.operation_id
            AND (o.status IN ('queued', 'running') OR o.finished_at >= now() - make_interval(days => %s))
        )
        AND NOT EXISTS (
            SELECT FROM server_operations o WHERE o.project_id = t.project_id
            AND o.status IN ('queued', 'running') AND
                o.payload->>'origin_snapshot_id' = t.id::text
        )
    """),
    Target("server_operations", "История фоновых операций", "t.finished_at", """
        t.status IN ('completed', 'failed', 'cancelled')
        AND NOT EXISTS (SELECT FROM managed_inventory_snapshots s WHERE s.operation_id = t.id)
        AND NOT (
            t.task_id IS NOT NULL AND (
                EXISTS (SELECT FROM project_tasks p WHERE p.after_task_id = t.task_id AND p.deleted_at IS NULL) OR
                EXISTS (SELECT FROM server_operations q WHERE q.project_id = t.project_id AND
                        q.status IN ('queued', 'running') AND q.payload->>'after_task_id' = t.task_id::text)
            ) AND t.id = (
                SELECT o.id FROM server_operations o WHERE o.task_id = t.task_id
                ORDER BY o.created_at DESC, o.id DESC LIMIT 1
            )
        )
    """),
    RUNS,
    Target("snapshots", "Снимки локальных обследований", "t.received_at", """
        NOT EXISTS (SELECT FROM runs r WHERE r.snapshot_id = t.id)
    """),
)
CATALOGS = Target("catalog_revisions", "Архивные редакции каталогов", condition="""
    NOT EXISTS (SELECT FROM catalog_sources s WHERE s.active_revision = t.id)
    AND NOT EXISTS (SELECT FROM server_operations o WHERE o.status = 'running')
    AND NOT EXISTS (SELECT FROM runs r WHERE r.source_revisions->>t.source = t.id::text)
    AND NOT EXISTS (
        SELECT FROM server_operations o WHERE o.result #>> ARRAY['catalogs', t.source] = t.id::text
            OR o.result #>> ARRAY['managed_inventory', 'catalogs', t.source, 'id'] = t.id::text
    )
    AND NOT EXISTS (
        SELECT FROM applicability_reports a WHERE
        a.results @> jsonb_build_array(jsonb_build_object('catalog', jsonb_build_object('revision', t.id::text)))
    )
""")


def setup(db, reports_days, catalogs_days, actor):
    db.execute("""
        UPDATE data_retention_policy
        SET reports_days = %s, catalogs_days = %s, updated_at = now(),
            next_at = CASE WHEN %s > 0 OR %s > 0 THEN now() END
        WHERE singleton
    """, (reports_days, catalogs_days, reports_days, catalogs_days))
    db.execute("INSERT INTO audit_events(user_id, event) VALUES (%s, 'retention_policy_updated')", (actor,))


def candidates(target, days, limit, *, lock=False):
    fields = sql.SQL("t.id") if lock and target in (RUNS, CATALOGS) else sql.SQL("t.ctid")
    order = sql.SQL(" ORDER BY {}, t.ctid").format(sql.SQL(target.age)) if lock else sql.SQL("")
    locking = sql.SQL(" FOR UPDATE OF t SKIP LOCKED") if lock else sql.SQL("")
    query = sql.SQL("""
        SELECT {fields} FROM {table} t
        WHERE {age} < now() - make_interval(days => %s) AND ({condition}){order}
        LIMIT %s{locking}
    """).format(fields=fields, table=sql.Identifier(target.table), age=sql.SQL(target.age),
                 condition=sql.SQL(target.condition), order=order, locking=locking)
    params = [days]
    if target.table in ("oval_reports", "applicability_reports", "managed_inventory_snapshots"):
        params.append(days)
    params.append(limit)
    return query, params


def preview(db, reports_days, catalogs_days):
    counts = {}
    for target, days in [(item, reports_days) for item in TARGETS] + [(CATALOGS, catalogs_days)]:
        if days:
            query, args = candidates(target, days, PREVIEW_LIMIT + 1)
            count = db.execute(sql.SQL("SELECT count(*) AS n FROM ({}) eligible").format(query), args).fetchone()["n"]
            counts[target.table] = f"{PREVIEW_LIMIT}+" if count > PREVIEW_LIMIT else count
    return counts


def remove(db, target, days):
    query, args = candidates(target, days, 1 if target == CATALOGS else BATCH_SIZE, lock=True)
    identifier = sql.Identifier(target.table)
    if target in (RUNS, CATALOGS):
        ids = [row["id"] for row in db.execute(query, args)]
        if not ids:
            return 0
        children = (("evidence", "run_id"), ("results", "run_id"), ("attempts", "run_id"), ("tasks", "run_id")
                    ) if target == RUNS else (("catalog_records", "revision_id"), ("catalog_documents", "revision_id"))
        for table, key in children:
            db.execute(sql.SQL("DELETE FROM {} WHERE {} = ANY(%s)").format(sql.Identifier(table), sql.Identifier(key)), (ids,))
        return db.execute(sql.SQL("DELETE FROM {} WHERE id = ANY(%s)").format(identifier), (ids,)).rowcount
    return db.execute(sql.SQL("""
        DELETE FROM {table} d USING ({query}) picked WHERE d.ctid = picked.ctid
    """).format(table=identifier, query=query), args).rowcount


def run_due():
    with connect() as db:
        policy = db.execute("""
            SELECT reports_days, catalogs_days FROM data_retention_policy
            WHERE singleton AND next_at <= now() FOR UPDATE SKIP LOCKED
        """).fetchone()
        if not policy:
            return
        counts, failed = {}, False
        if days := policy["reports_days"]:
            try:
                with db.transaction():
                    for target in TARGETS:
                        count = remove(db, target, days)
                        if count:
                            counts[target.table] = count
            except Error as exc:
                counts.clear()
                failed = True
                LOG.warning("Report retention deferred (%s)", type(exc).__name__)
        if days := policy["catalogs_days"]:
            try:
                with db.transaction():
                    db.execute("SET LOCAL statement_timeout = '60s'")
                    removed = remove(db, CATALOGS, days)
                    if removed:
                        counts[CATALOGS.table] = removed
            except Error as exc:
                failed = True
                LOG.warning("Catalog retention deferred (%s)", type(exc).__name__)
        db.execute("""
            UPDATE data_retention_policy
            SET last_at = now(),
                last_deleted_at = CASE WHEN %s THEN now() ELSE last_deleted_at END,
                last_deleted = CASE WHEN %s THEN %s ELSE last_deleted END, last_error = %s,
                next_at = now() + make_interval(mins => %s)
            WHERE singleton
        """, (bool(counts), bool(counts), Jsonb(counts), failed, 5 if failed else (1 if counts else 1440)))
        if counts:
            db.execute("INSERT INTO audit_events(event) VALUES ('retention_cleanup')")
        return counts


def serve():
    while True:
        try:
            run_due()
        except (Error, OSError) as exc:
            LOG.warning("Retention check failed (%s)", type(exc).__name__)
        time.sleep(60)
