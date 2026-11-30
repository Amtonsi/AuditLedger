"""Administration pages for saved project tasks and server maintenance."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb

from . import auth, coverage, managed_inventory, node_sources, protected_files, retention, server_jobs, snapshot_storage
from . import mfa, report_templates, task_windows
from .db import connect
from .sources.base import CatalogError


router = APIRouter(include_in_schema=False)
User = Annotated[dict, Depends(auth.current_user)]
Mode = Literal["inventory", "signed_exports", "pipeline"]
TaskMode = Literal["inventory", "signed_exports", "pipeline", "managed_inventory"]
Platform = Literal["any", "windows", "linux"]


@router.get("/projects/{project_id}/tasks")
def task_page(request: Request, project_id: UUID, user: User, operation: UUID | None = None,
              edit: UUID | None = None):
    return render_tasks(request, project_id, user, operation=operation, edit=edit)


def render_tasks(request, project_id, user, *, operation=None, error=None, draft=None, edit=None):
    from .app import context
    from .exchange_ui import templates_for

    with connect() as db:
        role = auth.access(db, user, project_id)
        project = db.execute("SELECT id, name, training FROM projects WHERE id = %s", (project_id,)).fetchone()
        tasks = db.execute("""
            SELECT t.*, t.next_at AT TIME ZONE (t.window_policy->>'timezone') AS next_local,
                   last.status, last.id AS last_id, last.waiting_window, last.waiting_dependency,
                   last.waiting_exclusive,
                   predecessor.name AS predecessor_name, p.name AS profile_name, rt.name AS report_template_name,
                   coalesce(p.mode, t.mode) AS effective_mode, coalesce(p.platform, t.platform) AS effective_platform,
                   coalesce(p.parallelism, t.parallelism) AS effective_parallelism
            FROM project_tasks t LEFT JOIN assessment_profiles p ON p.id = t.assessment_profile_id
            LEFT JOIN project_report_templates rt ON rt.project_id = t.project_id AND rt.id = t.report_template_id
            LEFT JOIN project_tasks predecessor ON predecessor.id = t.after_task_id
            LEFT JOIN LATERAL (
                SELECT id, status,
                    NOT audit_task_dependency_ready(t.project_id, payload->>'after_task_id') AS waiting_dependency,
                    EXISTS (SELECT FROM server_operations active
                        WHERE active.kind = 'task' AND active.status = 'running'
                          AND (q.payload->>'exclusive' = 'true' OR active.payload->>'exclusive' = 'true')
                    ) AS waiting_exclusive,
                    NOT audit_task_window_open(
                    coalesce(payload->'window_policy', t.window_policy), now()) AS waiting_window
                FROM server_operations q WHERE task_id = t.id ORDER BY created_at DESC, id DESC LIMIT 1
            ) last ON true WHERE t.project_id = %s ORDER BY t.created_at DESC, t.id
        """, (project_id,)).fetchall()
        runs = db.execute("""
            SELECT o.id, o.status, o.created_at, o.finished_at, coalesce(o.payload->>'name', t.name) AS name
            FROM server_operations o JOIN project_tasks t ON t.id = o.task_id
            WHERE o.project_id = %s ORDER BY o.created_at DESC, o.id DESC LIMIT 30
        """, (project_id,)).fetchall()
        selected = db.execute("SELECT * FROM server_operations WHERE project_id = %s AND id = %s",
                              (project_id, operation)).fetchone() if operation else None
        if operation and not selected:
            raise HTTPException(404, "Запуск задания не найден.")
        if selected and selected["result"] and "expected" in selected["result"]:
            receipts = db.execute("""
                SELECT outcome FROM project_task_receipts WHERE operation_id = %s ORDER BY received_at, source_key
            """, (operation,)).fetchall()
            outcomes = [row["outcome"] for row in receipts]
            selected["result"] = {"stages": server_jobs.pipeline_stages(outcomes, selected["result"]["expected"]),
                                  "outcomes": outcomes, "range_size": None}
        if edit:
            auth.access(db, user, project_id, ("administrator",))
            profile = next((task for task in tasks if task["id"] == edit), None)
            if not profile:
                raise HTTPException(404, "Задание не найдено.")
            if draft is None:
                start = db.execute("SELECT %s::timestamptz AT TIME ZONE %s AS local",
                                   (profile["scheduled_start"], profile["window_policy"]["timezone"])).fetchone()["local"]
                draft = {**profile, **profile["window_policy"], "interval": profile["interval_minutes"],
                         "start_at": start.isoformat(timespec="minutes") if start else "",
                         "mode": profile["effective_mode"], "platform": profile["effective_platform"],
                         "parallelism": profile["effective_parallelism"]}
        profiles = listing_profiles(db, project_id)
        pdf_html_templates = report_templates.listing(db, project_id)
        siem_templates = (templates_for(db, project_id) if selected and selected["status"] == "completed"
                          and selected["result"] and "stages" in selected["result"] and not project["training"] else [])
        groups, inventory_error = {}, None
        if not project["training"] and role == "administrator":
            try:
                groups = managed_inventory.groups_for(project_id)
            except CatalogError as exc:
                inventory_error = str(exc)
    response = context(request, "tasks.html", user=user, project=project, can_manage=role == "administrator",
                       tasks=tasks, runs=runs, selected=selected, modes=server_jobs.MODES,
                       operation_labels=server_jobs.LABELS,
                       coverage_status={key: value[1] for key, value in coverage.STATUSES.items()},
                       form_error=error, draft=draft or {}, edit=edit, profiles=profiles,
                       can_export_package=role in auth.WRITERS, siem_templates=siem_templates,
                       inventory_groups=groups, inventory_error=inventory_error,
                       inventory_labels=managed_inventory.LABELS, pdf_html_templates=pdf_html_templates)
    if error:
        response.status_code = 422
    return response


@router.post("/projects/{project_id}/tasks")
@router.post("/projects/{project_id}/tasks/{task_id}/edit")
def create_task(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                name: Annotated[str, Form(min_length=1, max_length=120)],
                mode: Annotated[TaskMode, Form()] = "inventory",
                scope: Annotated[str, Form(max_length=128)] = "",
                platform: Annotated[Platform, Form()] = "any",
                interval: Annotated[int, Form(ge=0, le=43200)] = 0,
                timezone: Annotated[str, Form(max_length=64)] = "UTC",
                allow_text: Annotated[str, Form(max_length=480)] = "",
                deny_text: Annotated[str, Form(max_length=480)] = "",
                parallelism: Annotated[int, Form(ge=1, le=4)] = 4,
                task_id: UUID | None = None, assessment_profile_id: Annotated[str, Form(max_length=36)] = "",
                inventory_group: Annotated[str, Form(max_length=48)] = "",
                after_task_id: Annotated[str, Form(max_length=36)] = "",
                exclusive: Annotated[bool, Form()] = False,
                start_at: Annotated[str, Form(max_length=16)] = "",
                export_directory: Annotated[str, Form(max_length=80)] = "",
                export_format: Annotated[Literal["pdf", "html", "xml"], Form()] = "pdf",
                report_template_id: Annotated[str, Form(max_length=36)] = ""):
    from . import task_reports

    auth.csrf_check(user, csrf)
    name, scope = name.strip(), scope.strip()
    error = None if name else "Введите название задания."
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        selected_profile = None
        if mode == "managed_inventory" and assessment_profile_id:
            error = "Для сетевой инвентаризации выберите индивидуальные параметры задания."
        elif assessment_profile_id:
            try:
                profile_id = UUID(assessment_profile_id)
                selected_profile = db.execute("SELECT * FROM assessment_profiles WHERE project_id = %s AND id = %s",
                                              (project_id, profile_id)).fetchone()
            except ValueError:
                pass
            if not selected_profile:
                error = "Профиль оценки не найден в этом проекте."
            else:
                mode, platform, parallelism = (selected_profile[key] for key in ("mode", "platform", "parallelism"))
        if not error and scope:
            try:
                node_sources.range_bounds(scope)
            except node_sources.SourceError as exc:
                error = str(exc)
        if not error and mode != "inventory" and db.execute(
                "SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]:
            error = "Для работы с узлами выберите рабочий проект."
        if not error and mode == "managed_inventory":
            try:
                group = managed_inventory.groups_for(project_id).get(inventory_group)
                if group is None:
                    raise CatalogError("Выберите настроенную группу узлов для этого проекта.")
                managed_inventory.validate_scope(group, scope, platform)
            except (CatalogError, node_sources.SourceError) as exc:
                error = str(exc)
        start = selected_template = None
        if not error:
            try:
                window = task_windows.policy(db, timezone.strip(), allow_text.strip(), deny_text.strip())
                start = task_windows.scheduled_start(db, start_at, window["timezone"])
                export_directory = export_directory.strip()
                if export_directory:
                    task_reports.export_destination(export_directory)
                if report_template_id:
                    if not export_directory or export_format == "xml":
                        raise CatalogError("Шаблон применяется к автовыгрузке PDF или HTML. Укажите подпапку и формат.")
                    try:
                        selected_template = UUID(report_template_id)
                    except ValueError as exc:
                        raise CatalogError("Выберите сохранённый шаблон отчёта этого проекта.") from exc
                    if not report_templates.find(db, project_id, selected_template):
                        raise CatalogError("Выберите сохранённый шаблон отчёта этого проекта.")
            except CatalogError as exc:
                error = str(exc)
        dependency = None
        if not error:
            db.execute("SELECT id FROM projects WHERE id = %s FOR NO KEY UPDATE", (project_id,))
            if task_id and not db.execute("""
                SELECT id FROM project_tasks WHERE project_id = %s AND id = %s FOR UPDATE
            """, (project_id, task_id)).fetchone():
                raise HTTPException(404, "Задание не найдено.")
            try:
                dependency = UUID(after_task_id) if after_task_id else None
            except ValueError:
                error = "Укажите существующее предварительное задание."
            if dependency:
                chain = db.execute("""
                    WITH RECURSIVE predecessors AS (
                        SELECT id, after_task_id FROM project_tasks WHERE project_id = %s AND id = %s
                        UNION
                        SELECT t.id, t.after_task_id FROM project_tasks t
                        JOIN predecessors p ON t.id = p.after_task_id WHERE t.project_id = %s
                    )
                    SELECT id FROM predecessors
                """, (project_id, dependency, project_id)).fetchall()
                if not chain or any(item["id"] == task_id for item in chain):
                    error = "Выберите предварительное задание этого проекта без циклической зависимости."
            if task_id and not error and db.execute("""
                SELECT 1 FROM project_tasks t JOIN server_operations o ON o.task_id = t.id
                WHERE t.project_id = %s AND t.id = %s AND o.status IN ('queued', 'running')
                  AND t.after_task_id IS DISTINCT FROM %s
            """, (project_id, task_id, dependency)).fetchone():
                error = "Чтобы изменить зависимость, завершите активный запуск или снимите его с очереди."
        if not error:
            profile = (name, mode, scope, platform if mode != "inventory" else "any", interval,
                       Jsonb(window), parallelism, selected_profile["id"] if selected_profile else None,
                       inventory_group if mode == "managed_inventory" else None, dependency, exclusive,
                       start, export_directory or None, export_format, selected_template)
            if task_id:
                changed = db.execute("""
                    UPDATE project_tasks SET name = %s, mode = %s, scope = %s, platform = %s,
                        interval_minutes = %s, window_policy = %s, parallelism = %s, assessment_profile_id = %s,
                        inventory_group = %s, after_task_id = %s, exclusive = %s,
                        scheduled_start = %s, export_directory = %s, export_format = %s, report_template_id = %s,
                        next_at = CASE WHEN %s::timestamptz IS NOT NULL THEN %s
                                       WHEN interval_minutes = 0 OR next_at IS NOT NULL
                                       THEN now() + make_interval(mins => NULLIF(%s, 0)) END
                    WHERE id = %s AND project_id = %s
                """, (*profile, start, start, interval, task_id, project_id)).rowcount
                if not changed:
                    raise HTTPException(404, "Задание не найдено.")
            else:
                db.execute("""
                    INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, scope, platform,
                                              interval_minutes, window_policy, parallelism, assessment_profile_id,
                                              inventory_group, after_task_id, exclusive, scheduled_start,
                                              export_directory, export_format, report_template_id, next_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                            coalesce(%s, now() + make_interval(mins => NULLIF(%s, 0))))
                """, (project_id, user["id"], user["id"], *profile, start, interval))
    if error:
        return render_tasks(request, project_id, user, error=error, edit=task_id, draft={
            "name": name, "mode": mode, "scope": scope, "platform": platform, "interval": interval,
            "timezone": timezone, "allow_text": allow_text, "deny_text": deny_text, "parallelism": parallelism,
            "assessment_profile_id": assessment_profile_id, "inventory_group": inventory_group,
            "after_task_id": after_task_id, "exclusive": exclusive, "start_at": start_at,
            "export_directory": export_directory, "export_format": export_format,
            "report_template_id": report_template_id,
        })
    return RedirectResponse(f"/projects/{project_id}/tasks", 303)


def listing_profiles(db, project_id):
    return db.execute("""
        SELECT p.*, (SELECT count(*) FROM project_tasks t WHERE t.assessment_profile_id = p.id) AS task_count
        FROM assessment_profiles p WHERE p.project_id = %s ORDER BY lower(p.name), p.id
    """, (project_id,)).fetchall()


@router.get("/projects/{project_id}/tasks/profiles")
def profiles_page(request: Request, project_id: UUID, user: User, edit: UUID | None = None):
    return render_profiles(request, project_id, user, edit)


def render_profiles(request, project_id, user, edit, *, error=None, draft=None):
    from .app import context

    with connect() as db:
        role = auth.access(db, user, project_id)
        if edit and role != "administrator":
            auth.access(db, user, project_id, ("administrator",))
        profile_list = listing_profiles(db, project_id)
        profile = next((item for item in profile_list if item["id"] == edit), None)
        if edit and not profile:
            raise HTTPException(404, "Профиль оценки не найден.")
    response = context(request, "assessment_profiles.html", user=user, profiles=profile_list,
                       edit=edit, draft=draft or profile or {}, can_manage=role == "administrator",
                       modes=server_jobs.MODES, form_error=error)
    if error:
        response.status_code = 422
    return response


@router.post("/projects/{project_id}/tasks/profiles")
@router.post("/projects/{project_id}/tasks/profiles/{profile_id}")
def save_profile(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                 name: Annotated[str, Form(max_length=120)], mode: Annotated[Mode, Form()],
                 platform: Annotated[Platform, Form()] = "any", parallelism: Annotated[int, Form(ge=1, le=4)] = 4,
                 profile_id: UUID | None = None):
    auth.csrf_check(user, csrf)
    name = name.strip()
    error = None
    try:
        with connect() as db:
            auth.access(db, user, project_id, ("administrator",))
            project = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()
            if not name:
                error = "Введите название профиля."
            elif mode != "inventory" and project["training"]:
                error = "Для приёма выгрузок выберите рабочий проект."
            else:
                values = (name, mode, platform if mode != "inventory" else "any", parallelism)
                if profile_id:
                    if not db.execute("""
                        UPDATE assessment_profiles SET name = %s, mode = %s, platform = %s, parallelism = %s
                        WHERE project_id = %s AND id = %s
                    """, (*values, project_id, profile_id)).rowcount:
                        raise HTTPException(404, "Профиль оценки не найден.")
                else:
                    db.execute("""
                        INSERT INTO assessment_profiles(project_id, name, mode, platform, parallelism)
                        VALUES (%s, %s, %s, %s, %s)
                    """, (project_id, *values))
    except UniqueViolation:
        error = "В проекте уже есть профиль с таким названием."
    if error:
        return render_profiles(request, project_id, user, profile_id, error=error,
                               draft={"name": name, "mode": mode, "platform": platform, "parallelism": parallelism})
    return RedirectResponse(f"/projects/{project_id}/tasks/profiles", 303)


@router.get("/projects/{project_id}/tasks/report-templates")
def report_templates_page(request: Request, project_id: UUID, user: User, edit: UUID | None = None):
    return render_report_templates(request, project_id, user, edit)


def render_report_templates(request, project_id, user, edit, *, error=None, draft=None):
    from .app import context

    with connect() as db:
        role = auth.access(db, user, project_id, ("administrator",)) if edit else auth.access(db, user, project_id)
        profiles = report_templates.listing(db, project_id)
        profile = next((item for item in profiles if item["id"] == edit), None)
        if edit and profile is None:
            raise HTTPException(404, "Шаблон отчёта не найден.")
    response = context(request, "report_templates.html", user=user, profiles=profiles, edit=edit,
                       can_manage=role == "administrator", error=error,
                       draft=draft if draft is not None else profile or {"sections": ["nodes", "catalogs"]},
                       sections=report_templates.SECTIONS, severities=report_templates.SEVERITIES)
    if error:
        response.status_code = 422
    return response


@router.post("/projects/{project_id}/tasks/report-templates")
@router.post("/projects/{project_id}/tasks/report-templates/{template_id}")
def save_report_template(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                         name: Annotated[str, Form(max_length=120)], template_id: UUID | None = None,
                         severities: Annotated[list[str] | None, Form()] = None,
                         sections: Annotated[list[str] | None, Form()] = None):
    auth.csrf_check(user, csrf)
    draft = {"name": name, "severities": severities or [], "sections": sections or []}
    try:
        with connect() as db:
            auth.access(db, user, project_id, ("administrator",))
            options = report_templates.configuration(**draft)
            values = (options["name"], options["severities"], options["sections"])
            if template_id:
                if not db.execute("""
                    UPDATE project_report_templates SET name = %s, severities = %s, sections = %s, updated_at = now()
                    WHERE project_id = %s AND id = %s
                """, (*values, project_id, template_id)).rowcount:
                    raise HTTPException(404, "Шаблон отчёта не найден.")
            else:
                saved = db.execute("""
                    INSERT INTO project_report_templates(project_id, name, severities, sections) VALUES (%s, %s, %s, %s)
                    RETURNING id
                """, (project_id, *values)).fetchone()
                template_id = saved["id"]
            db.execute("""
                INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES (%s, %s, 'report_template_saved', %s)
            """, (project_id, user["id"], template_id))
    except CatalogError as exc:
        return render_report_templates(request, project_id, user, template_id, error=str(exc), draft=draft)
    except UniqueViolation:
        return render_report_templates(request, project_id, user, template_id,
                                       error="В проекте уже есть шаблон с таким названием.", draft=draft)
    return RedirectResponse(f"/projects/{project_id}/tasks/report-templates", 303)


@router.post("/projects/{project_id}/tasks/{task_id}/{action}")
def action_task(project_id: UUID, task_id: UUID, action: Literal["start", "pause", "resume", "cancel"],
                user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    url = f"/projects/{project_id}/tasks"
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        task = db.execute("""
            SELECT * FROM project_tasks WHERE project_id = %s AND id = %s FOR UPDATE
        """, (project_id, task_id)).fetchone()
        if not task:
            raise HTTPException(404, "Задание не найдено.")
        if action == "start":
            result = server_jobs.enqueue(db, "task", user["id"], project_id=project_id, task_id=task_id)
            if result:
                url += f"?operation={result['id']}"
        elif action == "cancel":
            db.execute("""
                UPDATE server_operations SET status = 'cancelled', finished_at = now()
                WHERE project_id = %s AND task_id = %s AND status = 'queued'
            """, (project_id, task_id))
        else:
            if action == "resume" and not (task["interval_minutes"] or task["scheduled_start"]):
                raise HTTPException(422, "Это задание запускается вручную.")
            db.execute("""
                UPDATE project_tasks SET next_at = CASE WHEN %s THEN
                    CASE WHEN scheduled_start IS NOT NULL THEN greatest(scheduled_start, now())
                         ELSE now() + make_interval(mins => interval_minutes) END END,
                    scheduled_by = coalesce(%s, scheduled_by) WHERE id = %s
            """, (action == "resume",
                  user["id"] if action == "resume" else None, task_id))
    return RedirectResponse(url, 303)


@router.get("/projects/{project_id}/tasks/reports/{operation}")
def export_task_report(request: Request, project_id: UUID, operation: UUID, user: User,
                       format: Literal["html", "xml", "pdf"] = "html",
                       template: Annotated[str, Query(max_length=36)] = ""):
    from . import pipeline_report, task_reports

    with connect() as db:
        auth.access(db, user, project_id)
        saved = db.execute("""
            SELECT id, project_id, payload, result, started_at, finished_at FROM server_operations
            WHERE project_id = %s AND id = %s AND status = 'completed'
                  AND result ?| array['stages', 'managed_inventory', 'counts']
        """, (project_id, operation)).fetchone()
        if not saved:
            raise HTTPException(404, "Сводный отчёт запуска не найден.")
        options = None
        if format != "xml" and template != "standard":
            if template:
                try:
                    template_id = UUID(template)
                except ValueError as exc:
                    raise HTTPException(422, "Шаблон отчёта указан в неверном формате.") from exc
                options = report_templates.find(db, project_id, template_id)
                if options is None:
                    raise HTTPException(404, "Шаблон отчёта не найден.")
            else:
                options = saved["payload"].get("report_template")
        elif format == "xml" and template not in ("", "standard"):
            raise HTTPException(422, "Шаблон доступен только для PDF или HTML.")
        try:
            content = task_reports.render(db, saved, format, template=options)
        except CatalogError as exc:
            raise HTTPException(409, str(exc)) from exc
    return protected_files.download(content, pipeline_report.MEDIA_TYPES[format], f"auditledger-task-{operation}.{format}")


@router.get("/projects/{project_id}/network/managed-inventory")
def inventory_page(request: Request, project_id: UUID, user: User, report: UUID | None = None,
                   before: UUID | None = None):
    from .app import context
    from . import managed_audit_report, windows_audit

    with connect() as db:
        role = auth.access(db, user, project_id)
        rows = db.execute("""
            SELECT id, host(asset) AS asset, hostname, platform, transport, captured_at, origin_snapshot_id
            FROM managed_inventory_snapshots WHERE project_id = %s
              AND (%s::uuid IS NULL OR (captured_at, id) < (
                SELECT captured_at, id FROM managed_inventory_snapshots WHERE project_id = %s AND id = %s
              ))
            ORDER BY captured_at DESC, id DESC LIMIT 51
        """, (project_id, before, project_id, before)).fetchall()
        selected = None
        reassessments = []
        can_reassess = False
        if report is not None:
            selected = db.execute("""
                SELECT *, host(asset) AS address FROM managed_inventory_snapshots WHERE project_id = %s AND id = %s
            """, (project_id, report)).fetchone()
            if selected is None:
                raise HTTPException(404, "Снимок узла не найден.")
            try:
                selected = snapshot_storage.open_snapshot(selected)
            except CatalogError as exc:
                raise HTTPException(409, str(exc)) from exc
            origin = selected["origin_snapshot_id"] or selected["id"]
            reassessments = db.execute("""
                SELECT id, captured_at FROM managed_inventory_snapshots
                WHERE project_id = %s AND origin_snapshot_id = %s
                ORDER BY captured_at DESC, id DESC LIMIT 30
            """, (project_id, origin)).fetchall()
            if role == "administrator" and selected["platform"] == "windows":
                training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
                can_reassess = not training and bool(selected["report"].get("audit", {}).get("sections"))
    return context(request, "managed_inventory.html", user=user, rows=rows[:50], selected=selected,
                   can_reassess=can_reassess, reassessments=reassessments,
                   software_sources=managed_inventory.WINDOWS_SOURCES,
                   software_coverage_labels=managed_inventory.SOFTWARE_COVERAGE_LABELS,
                   software_groups=managed_inventory.WINDOWS_SOFTWARE_GROUPS,
                   audit_port_states=managed_audit_report.PORT_STATE, audit_levels=windows_audit.SEVERITY,
                   password_fields=windows_audit.PASSWORD_FIELDS,
                   next_page=rows[49]["id"] if len(rows) > 50 else None)


@router.post("/projects/{project_id}/network/managed-inventory/{report}/reassess")
def inventory_reassess(project_id: UUID, report: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        if db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]:
            raise HTTPException(409, "Для пересчёта выберите рабочий проект.")
        source = db.execute("""
            SELECT original.*, host(original.asset) AS asset, o.task_id
            FROM managed_inventory_snapshots s
            JOIN managed_inventory_snapshots original ON original.project_id = s.project_id
                AND original.id = coalesce(s.origin_snapshot_id, s.id)
            JOIN server_operations o ON o.id = original.operation_id
            WHERE s.project_id = %s AND s.id = %s
            FOR KEY SHARE OF original
        """, (project_id, report)).fetchone()
        if not source:
            raise HTTPException(404, "Снимок узла не найден.")
        if source["platform"] != "windows":
            raise HTTPException(409, "Для пересчёта нужен снимок аудита Windows.")
        try:
            source = snapshot_storage.open_snapshot(source)
        except CatalogError as exc:
            raise HTTPException(409, str(exc)) from exc
        if not source["report"].get("audit", {}).get("sections"):
            raise HTTPException(409, "Для пересчёта нужны сохранённые факты аудита Windows.")
        if source["task_id"] is None:
            raise HTTPException(409, "Исходное задание недоступно.")
        queued = server_jobs.enqueue(
            db, "task", user["id"], project_id=project_id, task_id=source["task_id"],
            payload={"name": "Пересчёт сохранённого снимка Windows", "mode": "managed_reassessment",
                     "scope": source["asset"], "origin_snapshot_id": str(source["id"]),
                     "window_policy": {"timezone": "UTC", "allow": [], "deny": []}},
        )
        if queued is None:
            raise HTTPException(409, "Для задания уже выполняется запуск.")
    return RedirectResponse(f"/projects/{project_id}/tasks?operation={queued['id']}#task-result", status_code=303)


@router.get("/projects/{project_id}/network/managed-inventory/{report}/download")
def inventory_download(project_id: UUID, report: UUID, user: User, format: Literal["json", "pdf", "html"] = "json"):
    from fastapi.responses import JSONResponse

    with connect() as db:
        auth.access(db, user, project_id)
        saved = db.execute("""
            SELECT id::text, project_id, operation_id::text, host(asset) AS asset, hostname, platform, transport,
                identity, captured_at, sha256, report, origin_snapshot_id::text FROM managed_inventory_snapshots
            WHERE project_id = %s AND id = %s
        """, (project_id, report)).fetchone()
    if not saved:
        raise HTTPException(404, "Снимок узла не найден.")
    try:
        saved = snapshot_storage.open_snapshot(saved)
    except CatalogError as exc:
        raise HTTPException(409, str(exc)) from exc
    del saved["project_id"]
    saved["captured_at"] = saved["captured_at"].isoformat()
    if format == "html":
        from .managed_audit_report import render_html

        return protected_files.download(render_html(saved), "text/html", f"inventory-{report}.html")
    if format == "pdf":
        import subprocess

        from . import managed_audit_report

        try:
            content = managed_audit_report.render_in_worker(saved)
        except (OSError, subprocess.SubprocessError) as exc:
            raise HTTPException(503, "Не удалось подготовить PDF. Снимок доступен в JSON.") from exc
        return protected_files.download(content, "application/pdf", f"inventory-{report}.pdf")
    return protected_files.download(JSONResponse(saved).body, "application/json", f"inventory-{report}.json")


@router.get("/projects/{project_id}/tasks/compare")
def compare_tasks(request: Request, project_id: UUID, user: User,
                  baseline: UUID | None = None, current: UUID | None = None,
                  format: Literal["pdf", "html"] | None = None):
    from . import oval_compare, task_compare
    from .app import context

    with connect() as db:
        auth.access(db, user, project_id)
        runs = db.execute("""
            SELECT o.id, o.task_id, o.created_at, coalesce(o.payload->>'name', t.name) AS name
            FROM server_operations o JOIN project_tasks t ON t.id = o.task_id
            WHERE o.project_id = %s AND o.status = 'completed' AND o.result IS NOT NULL
            ORDER BY o.created_at DESC, o.id DESC LIMIT 50
        """, (project_id,)).fetchall()
        selected = db.execute("""
            SELECT o.id, o.task_id, o.created_at, o.payload, o.result, coalesce(o.payload->>'name', t.name) AS name
            FROM server_operations o JOIN project_tasks t ON t.id = o.task_id
            WHERE o.project_id = %s AND o.status = 'completed' AND o.result IS NOT NULL AND o.id = ANY(%s)
        """, (project_id, [item for item in (baseline, current) if item])).fetchall()
        lookup = {item["id"]: item for item in selected}
        if any(item and item not in lookup for item in (baseline, current)):
            raise HTTPException(404, "Запуск для сравнения не найден.")
        for item in selected:
            if all(run["id"] != item["id"] for run in runs):
                runs.append(item)
        if current and not baseline:
            target = lookup[current]
            baseline = db.execute("""
                SELECT id FROM server_operations
                WHERE project_id = %s AND task_id = %s AND status = 'completed' AND result IS NOT NULL
                  AND (result ? 'managed_inventory') = %s
                  AND (created_at, id) < (%s, %s) ORDER BY created_at DESC, id DESC LIMIT 1
            """, (project_id, target["task_id"], "managed_inventory" in target["result"], target["created_at"], current)).fetchone()
            if baseline:
                query = f"baseline={baseline['id']}&current={current}" + (f"&format={format}" if format else "")
                return RedirectResponse(f"/projects/{project_id}/tasks/compare?{query}", 303)
        delta, error = None, None
        if baseline and current:
            try:
                delta = task_compare.compare(db, project_id, lookup[baseline], lookup[current])
            except (CatalogError, node_sources.SourceError) as exc:
                error = str(exc)
    if format:
        from . import pipeline_report, task_comparison_export

        if delta is None:
            raise HTTPException(422, error or "Выберите два завершённых запуска для выгрузки сравнения.")
        content = task_comparison_export.render(delta, lookup[baseline], lookup[current], format)
        return protected_files.download(content, pipeline_report.MEDIA_TYPES[format],
                                        f"auditledger-comparison-{baseline}-{current}.{format}")
    response = context(request, "task_compare.html", user=user, runs=runs, baseline=baseline, current=current,
                       delta=delta, error=error,
                       coverage_labels={**{key: value[1] for key, value in coverage.STATUSES.items()},
                                        **(managed_inventory.LABELS if delta and delta.get("managed") else {})},
                       oval_labels=oval_compare.LABELS)
    if error:
        response.status_code = 422
    return response


def require_server_admin(user):
    if not user["server_admin"]:
        raise HTTPException(403, "Требуется администратор сервера.")


@router.get("/settings")
def settings_view(request: Request, user: User):
    from . import maintenance
    from .app import context
    from .sources import bda, bdu

    require_server_admin(user)
    with connect() as db:
        catalogs = db.execute("""
            SELECT s.name, s.last_success, s.last_error, r.coverage, r.record_count
            FROM catalog_sources s LEFT JOIN catalog_revisions r ON r.id = s.active_revision
            WHERE s.name IN ('bdu', 'bda', 'cve') ORDER BY array_position(ARRAY['bdu','bda','cve'], s.name)
        """).fetchall()
        operations = db.execute("""
            SELECT id, kind, status, created_at, finished_at, error, result FROM server_operations
            WHERE project_id IS NULL ORDER BY created_at DESC, id DESC LIMIT 25
        """).fetchall()
        bda_counts = {row["kind"]: row["total"] for row in db.execute("""
            SELECT r.kind, count(*) AS total
            FROM catalog_sources s JOIN catalog_records r ON r.revision_id = s.active_revision
            WHERE s.name = 'bda' GROUP BY r.kind
        """).fetchall()}
    bda_kinds = {key: item[0] for key, item in bda.KINDS.items()} | {"vulnerabilities-software": bda.SOFTWARE_KIND}
    bda_sections = [(label, bda_counts.get(bda_kinds[key], 0)) for key, label in bda.SECTION_LABELS.items()]
    return context(request, "settings.html", user=user, catalogs=catalogs, operations=operations,
                   operation_labels=server_jobs.LABELS, state=maintenance.state(),
                   official_pages={"bdu": bdu.PAGE, "bda": bda.PAGE}, bdu_download=bdu.URL,
                   bda_sections=bda_sections)


def render_security(request, user, *, saved=False, error=None, status=200):
    from .app import context

    with connect() as db:
        required = mfa.required(db)
    response = context(request, "server_security.html", user=user, required=required, saved=saved, error=error)
    response.status_code = status
    return response


@router.get("/settings/security")
def security_view(request: Request, user: User, saved: bool = False):
    require_server_admin(user)
    return render_security(request, user, saved=saved)


@router.post("/settings/security")
def security_update(request: Request, user: User, csrf: Annotated[str, Form()],
                    mode: Annotated[Literal["required", "optional"], Form()],
                    password: Annotated[str, Form(max_length=256)], otp: Annotated[str, Form(max_length=6)]):
    require_server_admin(user)
    auth.csrf_check(user, csrf)
    try:
        auth.set_mfa_policy(user, mode == "required", password, otp, request.client.host if request.client else "local")
    except HTTPException as exc:
        response = render_security(request, user, error=exc.detail, status=exc.status_code)
        response.headers.update(exc.headers or {})
        return response
    return RedirectResponse("/settings/security?saved=1", 303)


def render_storage(request, db, user, *, draft=None, preview=None, saved=False):
    from .app import context

    policy = db.execute("""
        SELECT *, pg_size_pretty(pg_database_size(current_database())) AS database_size
        FROM data_retention_policy WHERE singleton
    """).fetchone()
    return context(request, "storage.html", user=user, policy=policy, draft=draft or policy,
                   targets=(*retention.TARGETS, retention.CATALOGS), preview=preview,
                   saved=saved, max_days=retention.MAX_DAYS)


@router.get("/settings/storage")
def storage_view(request: Request, user: User, saved: bool = False):
    require_server_admin(user)
    with connect() as db:
        return render_storage(request, db, user, saved=saved)


@router.post("/settings/storage")
def storage_update(request: Request, user: User, csrf: Annotated[str, Form()],
                   reports_days: Annotated[int, Form(ge=0, le=retention.MAX_DAYS)],
                   catalogs_days: Annotated[int, Form(ge=0, le=retention.MAX_DAYS)],
                   intent: Annotated[Literal["preview", "save"], Form()]):
    require_server_admin(user)
    auth.csrf_check(user, csrf)
    with connect() as db:
        if intent == "preview":
            draft = {"reports_days": reports_days, "catalogs_days": catalogs_days}
            return render_storage(request, db, user, draft=draft,
                                  preview=retention.preview(db, reports_days, catalogs_days))
        retention.setup(db, reports_days, catalogs_days, user["id"])
    return RedirectResponse("/settings/storage?saved=1", 303)


@router.post("/settings/update/{kind}")
def queue_update(kind: Literal["bdu", "bda", "cve", "oval", "software"], user: User,
                 csrf: Annotated[str, Form()], package: Annotated[str, Form(max_length=128)] = "",
                 via: Annotated[Literal["default", "mirror", "fstec"], Form()] = "default",
                 profile: Annotated[str, Form(max_length=63)] = ""):
    from . import maintenance, update_mirror

    require_server_admin(user)
    auth.csrf_check(user, csrf)
    if via == "fstec" and (kind != "oval" or package or profile or not maintenance.configured_path("AUDIT_UPDATE_ROOT")):
        raise HTTPException(422, "Источник ФСТЭК доступен только для обновления OVAL.")
    mirrored = (kind == "oval" and profile in update_mirror.oval_indexes()) if profile else kind in update_mirror.available()
    if via == "mirror" and (package or not mirrored):
        raise HTTPException(422, "Для этого источника нет пакета в локальном зеркале.")
    if via == "default" and (package or kind in {"oval", "software"}) and package not in maintenance.available(kind):
        raise HTTPException(422, "Выберите пакет из каталога обновлений на сервере.")
    with connect() as db:
        payload = {via: True} if via != "default" else {"package": package} if package else {}
        if via == "mirror" and profile:
            payload["profile"] = profile
        server_jobs.enqueue(db, kind, user["id"], payload=payload)
    return RedirectResponse("/settings", 303)
