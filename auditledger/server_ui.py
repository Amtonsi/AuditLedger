"""Administration pages for saved project tasks and server maintenance."""

from ipaddress import ip_address, ip_network
from typing import Annotated, Literal
from urllib.parse import urlencode
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from psycopg import sql
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb

from . import audit_accounts, auth, coverage, managed_collectors, managed_inventory, node_sources, protected_files, retention, server_jobs, snapshot_storage
from . import endpoint_agents, mfa, report_templates, task_windows
from .db import connect
from .sources.base import CatalogError


router = APIRouter(include_in_schema=False)
User = Annotated[dict, Depends(auth.current_user)]
Mode = Literal["inventory", "signed_exports", "pipeline"]
TaskMode = Literal["inventory", "signed_exports", "pipeline", "managed_inventory"]
Platform = Literal["any", "windows", "linux"]
SnapshotOrder = Literal["recent", "subnet_asc", "subnet_desc"]
SNAPSHOT_ORDER = {
    "recent": ("(s.captured_at, s.id)", "(anchor.captured_at, anchor.id)", "<", "s.captured_at DESC, s.id DESC"),
    "subnet_asc": ("(s.asset, s.captured_at, s.id)", "(anchor.asset, anchor.captured_at, anchor.id)",
                   ">", "s.asset ASC, s.captured_at ASC, s.id ASC"),
    "subnet_desc": ("(s.asset, s.captured_at, s.id)", "(anchor.asset, anchor.captured_at, anchor.id)",
                    "<", "s.asset DESC, s.captured_at DESC, s.id DESC"),
}


@router.get("/projects/{project_id}/tasks")
def task_page(request: Request, project_id: UUID, user: User, operation: UUID | None = None,
              edit: UUID | None = None, deleted: bool = False, account_deleted: bool = False,
              group_saved: bool = False, group_deleted: bool = False, saved: bool = False,
              groups: bool = False):
    return render_tasks(request, project_id, user, operation=operation, edit=edit, deleted=deleted,
                        account_deleted=account_deleted, group_saved=group_saved, group_deleted=group_deleted,
                        saved=saved, open_groups=groups)


def render_tasks(request, project_id, user, *, operation=None, error=None, draft=None, edit=None,
                 deleted=False, action_error=None, account_deleted=False, group_error=None,
                 group_draft=None, group_saved=False, group_deleted=False, saved=False, open_groups=False,
                 subnet_draft=None, subnet_error=None):
    from .app import context
    from .exchange_ui import templates_for
    from .managed_run_report import SERVICE_KIND_LABELS

    web_winrm = (user["server_admin"] and bool(managed_collectors.powershell()) and
                 (request.url.scheme == "https" or auth.local_setup(request)))
    with connect() as db:
        role = auth.access(db, user, project_id)
        project = db.execute("SELECT id, name, training, subnet_presets, inventory_groups FROM projects WHERE id = %s",
                             (project_id,)).fetchone()
        tasks = db.execute("""
            SELECT t.*, t.next_at AT TIME ZONE (t.window_policy->>'timezone') AS next_local,
                   last.status, last.id AS last_id, last.waiting_window, last.waiting_dependency,
                   last.waiting_exclusive, last.empty_collection,
                   predecessor.name AS predecessor_name, p.name AS profile_name, rt.name AS report_template_name,
                   coalesce(p.mode, t.mode) AS effective_mode, coalesce(p.platform, t.platform) AS effective_platform,
                   coalesce(p.parallelism, t.parallelism) AS effective_parallelism
            FROM project_tasks t LEFT JOIN assessment_profiles p ON p.id = t.assessment_profile_id
            LEFT JOIN project_report_templates rt ON rt.project_id = t.project_id AND rt.id = t.report_template_id
            LEFT JOIN project_tasks predecessor ON predecessor.id = t.after_task_id
            LEFT JOIN LATERAL (
                SELECT id, status,
                    result @> '{"managed_inventory":{"received":0}}'::jsonb
                    AND NOT result @> '{"managed_inventory":{"discovery_only":true}}'::jsonb AS empty_collection,
                    NOT audit_task_dependency_ready(t.project_id, payload->>'after_task_id') AS waiting_dependency,
                    EXISTS (SELECT FROM server_operations active
                        WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
                          AND (q.payload->>'exclusive' = 'true' OR active.payload->>'exclusive' = 'true')
                    ) AS waiting_exclusive,
                    NOT audit_task_window_open(
                    coalesce(payload->'window_policy', t.window_policy), now()) AS waiting_window
                FROM server_operations q WHERE task_id = t.id ORDER BY created_at DESC, id DESC LIMIT 1
            ) last ON true WHERE t.project_id = %s AND t.deleted_at IS NULL ORDER BY t.created_at DESC, t.id
        """, (project_id,)).fetchall()
        runs = db.execute("""
            SELECT o.id, o.status, o.created_at, o.finished_at, coalesce(o.payload->>'name', t.name) AS name,
                   o.result @> '{"managed_inventory":{"received":0}}'::jsonb
                   AND NOT o.result @> '{"managed_inventory":{"discovery_only":true}}'::jsonb AS empty_collection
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
        groups, inventory_options, accounts, registries, inventory_error = {}, {}, {}, {}, None
        if not project["training"] and role == "administrator":
            accounts = audit_accounts.listing(db, project_id)
            if web_winrm or any(group.get("rpc_registry") for group in project["inventory_groups"]):
                registries = managed_inventory.rpc_registries(db, project_id)
            try:
                configured = managed_inventory.configured_groups_for(project_id)
                groups = managed_inventory.project_groups(configured, project["inventory_groups"], accounts,
                                                         project=project_id, registries=registries)
                if agent_group := managed_inventory.registered_agent_group(db, project_id):
                    groups[agent_group.id] = agent_group
                inventory_options = managed_inventory.group_options(configured)
            except CatalogError as exc:
                inventory_error = str(exc)
            for task in tasks:
                if task["effective_mode"] == "managed_inventory":
                    task["audit_setup_error"] = audit_setup_error(task, groups, task["effective_platform"])
    response = context(request, "tasks.html", user=user, project=project, can_manage=role == "administrator",
                       tasks=tasks, runs=runs, selected=selected, modes=server_jobs.MODES,
                       operation_labels=server_jobs.LABELS,
                       coverage_status={key: value[1] for key, value in coverage.STATUSES.items()},
                       form_error=error, draft=draft or {}, edit=edit, profiles=profiles,
                       task_deleted=deleted, task_action_error=action_error, task_saved=saved,
                       can_export_package=role in auth.WRITERS, siem_templates=siem_templates,
                       inventory_groups=groups, inventory_options=inventory_options, inventory_error=inventory_error,
                       audit_accounts=accounts, account_deleted=account_deleted,
                       group_error=group_error, group_draft=group_draft, group_saved=group_saved,
                       subnet_draft=subnet_draft, subnet_error=subnet_error,
                       group_deleted=group_deleted, open_groups=open_groups,
                       web_winrm=web_winrm, rpc_registries=registries,
                       rpc_member_groups={key: group.name for key, group in groups.items()
                                          if group.windows and group.windows.transport == "rpc"
                                          and group.windows._rpc_targets and group.windows._audit_account},
                       inventory_labels=managed_inventory.LABELS, inventory_service_labels=SERVICE_KIND_LABELS,
                       agent_states=endpoint_agents.STATES,
                       pdf_html_templates=pdf_html_templates)
    if action_error:
        response.status_code = 409
    elif error or group_error or subnet_error:
        response.status_code = 422
    return response


@router.post("/projects/{project_id}/tasks")
@router.post("/projects/{project_id}/tasks/{task_id}/edit")
def create_task(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                name: Annotated[str, Form(min_length=1, max_length=120)],
                mode: Annotated[TaskMode, Form()] = "inventory",
                scope: Annotated[str, Form(max_length=128)] = "",
                scope_preset: Annotated[str, Form(max_length=64)] = "",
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
    timezone = timezone.strip()
    error = None if name else "Введите название задания."
    audit_draft = False
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        project = db.execute("SELECT training, inventory_groups, subnet_presets FROM projects WHERE id = %s FOR NO KEY UPDATE",
                             (project_id,)).fetchone()
        current = None
        if task_id:
            # The scheduler clears scheduled_start when it queues the first run.
            # next_at can differ from it after a pause and resume.
            current = db.execute("""
                SELECT scheduled_start, scheduled_start AT TIME ZONE (window_policy->>'timezone') AS local_start,
                       window_policy->>'timezone' AS timezone, interval_minutes,
                       scheduled_start IS NOT NULL AND next_at IS NOT NULL AS pending_first_start
                FROM project_tasks WHERE project_id = %s AND id = %s AND deleted_at IS NULL FOR UPDATE
            """, (project_id, task_id)).fetchone()
            if not current:
                raise HTTPException(404, "Задание не найдено.")
        if scope_preset:
            try:
                allowed = set(project["subnet_presets"])
                if scope_preset not in allowed:
                    allowed.update(network for group in managed_inventory.groups_for(project_id).values()
                                   for network in group.networks)
                if scope_preset not in allowed:
                    raise CatalogError("Выбранная подсеть больше не доступна для этого проекта.")
                scope = scope_preset
            except CatalogError as exc:
                error = str(exc)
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
        if not error and mode != "inventory" and project["training"]:
            error = "Для работы с узлами выберите рабочий проект."
        if not error and mode == "managed_inventory":
            try:
                configured = managed_inventory.groups_for(project_id)
                if not inventory_group and len(configured) == 1:
                    inventory_group = next(iter(configured))
                group = configured.get(inventory_group)
                if group:
                    rpc = group.windows and group.windows.transport == "rpc"
                    if not scope and not rpc and len(group.networks) == 1:
                        scope = group.networks[0]
                    if not scope and rpc and not group.windows._rpc_targets and len(project["subnet_presets"]) == 1:
                        scope = project["subnet_presets"][0]
                    managed_inventory.validate_scope(group, scope, platform)
                elif any(item["id"] == inventory_group for item in project["inventory_groups"]):
                    audit_draft = True
                else:
                    raise CatalogError("Для режима «Аудит» выберите группу в этом проекте.")
            except (CatalogError, node_sources.SourceError) as exc:
                error = str(exc)
        start = selected_template = None
        keep_next = False
        if not error:
            try:
                window = task_windows.policy(db, timezone, allow_text.strip(), deny_text.strip())
                local_start = current["local_start"] if current else None
                same_start = bool(current and start_at == (local_start.isoformat(timespec="minutes") if local_start else "")
                                  and (not local_start or timezone == current["timezone"]))
                keep_next = same_start and (interval == current["interval_minutes"] or current["pending_first_start"])
                start = current["scheduled_start"] if same_start else task_windows.scheduled_start(db, start_at, timezone)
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
            try:
                dependency = UUID(after_task_id) if after_task_id else None
            except ValueError:
                error = "Укажите существующее предварительное задание."
            if dependency:
                chain = db.execute("""
                    WITH RECURSIVE predecessors AS (
                        SELECT id, after_task_id FROM project_tasks
                        WHERE project_id = %s AND id = %s AND deleted_at IS NULL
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
                        next_at = CASE WHEN %s THEN NULL
                                       WHEN %s THEN next_at
                                       WHEN NOT %s AND %s::timestamptz IS NOT NULL THEN %s
                                       WHEN interval_minutes = 0 OR next_at IS NOT NULL
                                       THEN now() + make_interval(mins => NULLIF(%s, 0)) END
                    WHERE id = %s AND project_id = %s
                """, (*profile, audit_draft, bool(keep_next), same_start, start, start, interval, task_id, project_id)).rowcount
                if not changed:
                    raise HTTPException(404, "Задание не найдено.")
            else:
                db.execute("""
                    INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, scope, platform,
                                              interval_minutes, window_policy, parallelism, assessment_profile_id,
                                              inventory_group, after_task_id, exclusive, scheduled_start,
                                              export_directory, export_format, report_template_id, next_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                            CASE WHEN NOT %s THEN coalesce(%s, now() + make_interval(mins => NULLIF(%s, 0))) END)
                """, (project_id, user["id"], user["id"], *profile, audit_draft, start, interval))
    if error:
        return render_tasks(request, project_id, user, error=error, edit=task_id, draft={
            "name": name, "mode": mode, "scope": scope, "platform": platform, "interval": interval,
            "timezone": timezone, "allow_text": allow_text, "deny_text": deny_text, "parallelism": parallelism,
            "assessment_profile_id": assessment_profile_id, "inventory_group": inventory_group,
            "after_task_id": after_task_id, "exclusive": exclusive, "start_at": start_at,
            "export_directory": export_directory, "export_format": export_format,
            "report_template_id": report_template_id,
        })
    return RedirectResponse(f"/projects/{project_id}/tasks?saved=1#saved-tasks", 303)


@router.post("/projects/{project_id}/tasks/subnets")
def save_task_subnets(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                      subnets: Annotated[str, Form(max_length=4096)] = ""):
    auth.csrf_check(user, csrf)
    try:
        with connect() as db:
            auth.access(db, user, project_id, ("administrator",))
            networks = [str(ip_network(line.strip(), strict=True)) for line in subnets.splitlines() if line.strip()]
            if len(networks) > 32:
                raise ValueError
            db.execute("UPDATE projects SET subnet_presets = %s WHERE id = %s",
                       (list(dict.fromkeys(networks)), project_id))
    except ValueError:
        return render_tasks(request, project_id, user, subnet_draft=subnets,
                            subnet_error="Укажите до 32 подсетей в формате CIDR, по одной в строке.")
    return RedirectResponse(f"/projects/{project_id}/tasks#task-subnets", 303)


@router.post("/projects/{project_id}/tasks/inventory-groups")
def save_inventory_group(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                         name: Annotated[str, Form(min_length=1, max_length=100)],
                         option: Annotated[str, Form(max_length=128)] = "",
                         group_id: Annotated[str, Form(max_length=48)] = "",
                         account: Annotated[str, Form(max_length=36)] = "",
                         winrm_network: Annotated[str, Form(max_length=64)] = "",
                         winrm_suffix: Annotated[str, Form(max_length=253)] = "",
                         winrm_allow_http: Annotated[bool, Form()] = False,
                         rpc_registry: Annotated[str, Form(max_length=36)] = "",
                         rpc_groups: Annotated[list[str] | None, Form(max_length=31)] = None):
    auth.csrf_check(user, csrf)
    name = name.strip()
    group = {"id": group_id or "local-" + uuid4().hex, "name": name, "option": option, "account": account}
    if option in managed_inventory.WEB_OPTIONS:
        require_server_admin(user)
        if request.url.scheme != "https" and not auth.local_setup(request):
            raise HTTPException(403, "Откройте AuditLedger по HTTPS или напрямую на сервере.")
        if option == managed_inventory.WEB_WINRM:
            group["winrm"] = {"network": winrm_network.strip(), "suffix": winrm_suffix.strip(),
                              "allow_http": winrm_allow_http}
        elif option == managed_inventory.WEB_RPC_COMBINED:
            group["rpc_groups"] = rpc_groups or []
            group["account"] = ""
    try:
        with connect() as db:
            auth.access(db, user, project_id, ("administrator",))
            project = db.execute("SELECT training, inventory_groups FROM projects WHERE id = %s FOR UPDATE",
                                 (project_id,)).fetchone()
            if project["training"]:
                raise CatalogError("Выберите рабочий проект.")
            if not name or any(ord(char) < 32 or ord(char) == 127 for char in name):
                raise CatalogError("Укажите название группы.")
            profile = None
            if option and option not in managed_inventory.WEB_OPTIONS:
                configured = managed_inventory.configured_groups_for(project_id)
                profile = managed_inventory.group_options(configured).get(option)
                if profile is None:
                    raise CatalogError("Выберите доступную область профиля или оставьте профиль на потом.")
            if option == managed_inventory.WEB_RPC_COMBINED:
                if not managed_collectors.powershell():
                    raise CatalogError("Для RPC нужен сервер AuditLedger на Windows.")
                if group["id"] in group["rpc_groups"]:
                    raise CatalogError("Группа не может включать саму себя.")
                members = managed_inventory.project_groups(
                    {}, project["inventory_groups"], audit_accounts.listing(db, project_id), project=project_id,
                    registries=managed_inventory.rpc_registries(db, project_id),
                )
                managed_inventory.rpc_combined_group(project_id, group, members)
            elif option in (managed_inventory.WEB_WINRM, managed_inventory.WEB_RPC):
                if not managed_collectors.powershell():
                    raise CatalogError("Для подключения Windows этим способом нужен сервер AuditLedger на Windows.")
                record = audit_accounts.listing(db, project_id).get(account) if account else None
                username = record["username"] if record else ""
                registries = {}
                if option == managed_inventory.WEB_RPC:
                    group["rpc_username"] = username
                    if rpc_registry:
                        registries = managed_inventory.rpc_registries(db, project_id)
                        registry = registries.get(rpc_registry)
                        if registry is None:
                            raise CatalogError("Выберите реестр из этого проекта.")
                        group["rpc_registry"] = {"id": rpc_registry, "sha256": registry["sha256"]}
                else:
                    group["winrm"]["username"] = username
                managed_inventory.web_windows_group(project_id, group, record, registries=registries)
            elif account:
                record = audit_accounts.listing(db, project_id).get(account)
                if not record:
                    raise CatalogError("Эта учётная запись недоступна. Выберите другую.")
                if profile and not audit_accounts.compatible(profile[0], record):
                    windows = profile[0].windows
                    if windows and windows.transport == "winrm":
                        raise CatalogError(f"Для выбранного профиля нужна учётная запись с логином {windows.username}.")
                    raise CatalogError("Сохранённый пароль доступен для профиля Windows WinRM HTTPS. Для выбранного профиля используйте его данные доступа.")
            groups = project["inventory_groups"]
            if group_id:
                for index, current in enumerate(groups):
                    if current["id"] == group_id:
                        groups[index] = group
                        break
                else:
                    raise HTTPException(404, "Группа не найдена.")
            else:
                if len(groups) >= 32:
                    raise CatalogError("В проекте можно сохранить до 32 групп.")
                groups.append(group)
            db.execute("UPDATE projects SET inventory_groups = %s WHERE id = %s", (Jsonb(groups), project_id))
            db.execute("INSERT INTO audit_events(project_id, user_id, event) VALUES (%s, %s, 'inventory_group_saved')",
                       (project_id, user["id"]))
    except CatalogError as exc:
        return render_tasks(request, project_id, user, group_error=str(exc),
                            group_draft={**group, "id": group_id})
    return RedirectResponse(f"/projects/{project_id}/tasks?group_saved=1#task-inventory-groups", 303)


@router.post("/projects/{project_id}/tasks/inventory-groups/{group_id}/delete")
def delete_inventory_group(request: Request, project_id: UUID, group_id: str, user: User,
                           csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        groups = db.execute("SELECT inventory_groups FROM projects WHERE id = %s FOR UPDATE",
                            (project_id,)).fetchone()["inventory_groups"]
        remaining = [group for group in groups if group["id"] != group_id]
        if len(remaining) == len(groups):
            raise HTTPException(404, "Группа не найдена.")
        task = db.execute("""
            SELECT name FROM project_tasks
            WHERE project_id = %s AND inventory_group = %s AND deleted_at IS NULL
            ORDER BY name, id LIMIT 1
        """, (project_id, group_id)).fetchone()
        active = db.execute("""
            SELECT 1 FROM server_operations WHERE project_id = %s AND kind = 'task'
              AND status IN ('queued', 'running') AND payload->>'inventory_group' = %s LIMIT 1
        """, (project_id, group_id)).fetchone()
        if not task and not active:
            db.execute("UPDATE projects SET inventory_groups = %s WHERE id = %s", (Jsonb(remaining), project_id))
            db.execute("""
                INSERT INTO audit_events(project_id, user_id, event, object_id)
                VALUES (%s, %s, 'inventory_group_deleted', %s)
            """, (project_id, user["id"], UUID(group_id.removeprefix("local-"))))
    if task or active:
        detail = (f"Группа используется в задании «{task['name']}». Сначала выберите в задании другую группу."
                  if task else "Сначала дождитесь завершения запуска этой группы или снимите его с очереди.")
        response = render_tasks(request, project_id, user, group_error=detail)
        response.status_code = 409
        return response
    return RedirectResponse(f"/projects/{project_id}/tasks?group_deleted=1#task-inventory-groups", 303)


@router.post("/projects/{project_id}/tasks/audit-accounts")
def save_audit_account(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                       name: Annotated[str, Form(min_length=1, max_length=100)],
                       username: Annotated[str, Form(min_length=1, max_length=80)],
                       password: Annotated[str, Form(max_length=256)] = "",
                       account: Annotated[UUID | None, Form()] = None):
    auth.csrf_check(user, csrf)
    if request.url.scheme != "https" and not auth.local_setup(request):
        raise HTTPException(403, "Для настройки учётной записи откройте AuditLedger по HTTPS или напрямую на сервере.")
    try:
        with connect() as db:
            auth.access(db, user, project_id, ("administrator",))
            project = db.execute("SELECT training FROM projects WHERE id = %s FOR UPDATE", (project_id,)).fetchone()
            if project["training"]:
                raise CatalogError("Выберите рабочий проект.")
            audit_accounts.save(db, project_id, account, name.strip(), username.strip(), password)
            db.execute("INSERT INTO audit_events(project_id, user_id, event) VALUES (%s, %s, 'audit_account_saved')",
                       (project_id, user["id"]))
    except UniqueViolation:
        return render_tasks(request, project_id, user, error="Учётная запись с таким названием уже существует.")
    except CatalogError as exc:
        return render_tasks(request, project_id, user, error=str(exc))
    return RedirectResponse(f"/projects/{project_id}/tasks#audit-accounts", 303)


@router.post("/projects/{project_id}/tasks/audit-accounts/{account}/delete")
def delete_audit_account(project_id: UUID, account: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        db.execute("SELECT id FROM projects WHERE id = %s FOR UPDATE", (project_id,))
        deleted = db.execute("""
            DELETE FROM audit_accounts WHERE project_id = %s AND id = %s RETURNING id
        """, (project_id, account)).fetchone()
        if not deleted:
            raise HTTPException(404, "Учётная запись аудита не найдена.")
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES (%s, %s, 'audit_account_deleted', %s)
        """, (project_id, user["id"], account))
    return RedirectResponse(f"/projects/{project_id}/tasks?account_deleted=1#audit-accounts", 303)


def listing_profiles(db, project_id):
    return db.execute("""
        SELECT p.*, (SELECT count(*) FROM project_tasks t
                     WHERE t.assessment_profile_id = p.id AND t.deleted_at IS NULL) AS task_count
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


def audit_setup_error(task, groups, platform):
    group = groups.get(task["inventory_group"])
    if group is None:
        return "Подключите профиль доступа в настройках группы, чтобы запустить аудит."
    try:
        managed_inventory.validate_scope(group, task["scope"], platform)
    except (CatalogError, node_sources.SourceError) as exc:
        return str(exc)
    return None


@router.post("/projects/{project_id}/tasks/{task_id}/{action}")
def action_task(request: Request, project_id: UUID, task_id: UUID,
                action: Literal["start", "pause", "resume", "cancel", "delete"],
                user: User, csrf: Annotated[str, Form()], confirmed: Annotated[bool, Form()] = False,
                operation_id: Annotated[UUID | None, Form()] = None):
    auth.csrf_check(user, csrf)
    url = f"/projects/{project_id}/tasks"
    cancel_error = None
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        if action == "delete":
            db.execute("SELECT id FROM projects WHERE id = %s FOR NO KEY UPDATE", (project_id,))
        task = db.execute("""
            SELECT * FROM project_tasks WHERE project_id = %s AND id = %s AND deleted_at IS NULL FOR UPDATE
        """, (project_id, task_id)).fetchone()
        if not task:
            raise HTTPException(404, "Задание не найдено.")
        if action in ("start", "resume") and task["mode"] == "managed_inventory":
            try:
                error = audit_setup_error(task, managed_inventory.groups_for(project_id), task["platform"])
            except CatalogError as exc:
                error = str(exc)
            if error:
                raise HTTPException(409, error)
        if action == "delete":
            if not confirmed:
                raise HTTPException(422, "Подтвердите удаление задания.")
            active = db.execute("""
                SELECT 1 FROM server_operations WHERE project_id = %s AND task_id = %s
                  AND status IN ('queued', 'running') FOR UPDATE
            """, (project_id, task_id)).fetchone()
            dependent = db.execute("""
                SELECT 1 FROM project_tasks WHERE project_id = %s AND after_task_id = %s AND deleted_at IS NULL
            """, (project_id, task_id)).fetchone()
            if not (active or dependent):
                db.execute("""
                    UPDATE project_tasks SET deleted_at = now(), next_at = NULL, scheduled_start = NULL
                    WHERE project_id = %s AND id = %s
                """, (project_id, task_id))
                db.execute("""
                    INSERT INTO audit_events(project_id, user_id, event, object_id)
                    VALUES (%s, %s, 'task_deleted', %s)
                """, (project_id, user["id"], task_id))
                url += "?deleted=1"
        elif action == "start":
            result = server_jobs.enqueue(db, "task", user["id"], project_id=project_id, task_id=task_id)
            if result:
                url += f"?operation={result['id']}"
        elif action == "cancel":
            if operation_id is None:
                cancel_error = "Обновите страницу заданий и повторите отмену нужного запуска."
            elif not db.execute("""
                UPDATE server_operations SET status = 'cancelled', finished_at = now()
                WHERE id = %s AND project_id = %s AND task_id = %s AND status = 'queued'
            """, (operation_id, project_id, task_id)).rowcount:
                cancel_error = "Запуск больше не находится в очереди. Проверьте актуальный статус."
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
    if cancel_error:
        return render_tasks(request, project_id, user, action_error=cancel_error)
    if action == "delete" and (active or dependent):
        message = ("Снимите задание с очереди или дождитесь завершения запуска." if active else
                   "Уберите зависимость от этого задания в настройках других заданий.")
        return render_tasks(request, project_id, user, action_error=message)
    return RedirectResponse(url, 303)


@router.get("/projects/{project_id}/tasks/reports/{operation}")
def export_task_report(request: Request, project_id: UUID, operation: UUID, user: User,
                       format: Literal["html", "xml", "pdf"] = "html",
                       template: Annotated[str, Query(max_length=36)] = "", encrypted: bool = False):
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
            elif "managed_inventory" not in saved["result"]:
                options = saved["payload"].get("report_template")
        elif format == "xml" and template not in ("", "standard"):
            raise HTTPException(422, "Шаблон доступен только для PDF или HTML.")
        try:
            content = task_reports.render(db, saved, format, template=options)
        except CatalogError as exc:
            raise HTTPException(409, str(exc)) from exc
    return protected_files.download_report(request, content, pipeline_report.MEDIA_TYPES[format],
                                           f"auditledger-task-{operation}.{format}", encrypted=encrypted)


@router.get("/projects/{project_id}/network/managed-inventory")
def inventory_page(request: Request, project_id: UUID, user: User, report: UUID | None = None,
                   before: UUID | None = None, q: Annotated[str, Query(max_length=253, pattern=r"^[^\x00]*$")] = "",
                   subnet: Annotated[str, Query(max_length=64)] = "", sort: SnapshotOrder = "recent",
                   history: bool = False):
    from .app import context
    from . import managed_audit_report, windows_audit

    q, subnet = q.strip(), subnet.strip()
    network, filter_error = None, None
    if subnet:
        try:
            if "%" in subnet:
                raise ValueError("Scoped addresses are unsupported")
            network = str(ip_network(subnet, strict=False))
        except ValueError:
            filter_error = "Укажите подсеть в формате CIDR, например 192.168.152.0/24 или 2001:db8::/64."
    try:
        search_address = str(ip_address(q)) if "%" not in q else None
    except ValueError:
        search_address = None
    filter_values = {key: value for key, value in (("q", q), ("subnet", subnet), ("sort", sort))
                     if value and (key != "sort" or value != "recent")}
    archive_filter = urlencode({**filter_values, "history": "1"})
    filters = archive_filter if history else urlencode(filter_values)

    with connect() as db:
        role = auth.access(db, user, project_id)
        rows = []
        if not filter_error:
            row_key, cursor_key, direction, order = SNAPSHOT_ORDER[sort]
            rows_source = (sql.SQL("SELECT * FROM managed_inventory_snapshots WHERE project_id = %(project)s")
                           if history else managed_inventory.CURRENT_SNAPSHOTS)
            query = sql.SQL("""
                WITH snapshots AS ({rows_source})
                SELECT s.id, host(s.asset) AS asset, s.hostname, s.platform, s.transport, s.captured_at, s.origin_snapshot_id
                FROM snapshots s
                LEFT JOIN managed_inventory_snapshots anchor ON anchor.project_id = s.project_id AND anchor.id = %(before)s
                WHERE s.project_id = %(project)s
                  AND (%(subnet)s::cidr IS NULL OR s.asset <<= %(subnet)s::cidr)
                  AND (strpos(lower(s.hostname COLLATE pg_catalog.pg_c_utf8), lower(%(search)s COLLATE pg_catalog.pg_c_utf8)) > 0 OR
                       CASE WHEN %(address)s::inet IS NULL THEN strpos(host(s.asset), lower(%(search)s)) > 0
                            ELSE s.asset = %(address)s::inet END)
                  AND (%(before)s::uuid IS NULL OR {row_key} {direction} {cursor_key})
                ORDER BY {order} LIMIT 51
            """).format(rows_source=rows_source, row_key=sql.SQL(row_key), direction=sql.SQL(direction), cursor_key=sql.SQL(cursor_key),
                        order=sql.SQL(order))
            rows = db.execute(query, {"project": project_id, "before": before, "subnet": network,
                                      "search": q, "address": search_address}).fetchall()
        selected = None
        reassessments = []
        can_reassess = False
        if report is not None:
            selected = db.execute("""
                SELECT s.*, host(s.asset) AS address, o.kind AS operation_kind,
                       t.id IS NOT NULL AS source_task_available
                FROM managed_inventory_snapshots s JOIN server_operations o ON o.id = s.operation_id
                LEFT JOIN project_tasks t ON t.id = o.task_id AND t.deleted_at IS NULL
                WHERE s.project_id = %s AND s.id = %s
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
            if role == "administrator" and selected["platform"] == "windows" and selected["source_task_available"]:
                training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
                can_reassess = not training and bool(selected["report"].get("audit", {}).get("sections"))
    from . import snapshot_supplement

    selected_report = selected["report"] if selected else {}
    coverage_rows = (snapshot_supplement.coverage_rows(selected_report, selected["transport"])
                     if selected_report.get("audit", {}).get("sections") else [])
    return context(request, "managed_inventory.html", user=user, rows=rows[:50], selected=selected,
                   can_reassess=can_reassess, reassessments=reassessments, can_manage_agents=role == "administrator",
                   snapshot_query=q, snapshot_subnet=subnet, snapshot_sort=sort, snapshot_filters=filters,
                   snapshot_filter_error=filter_error, snapshot_history=history,
                   snapshot_view_filters=urlencode(filter_values) if history else archive_filter,
                   software_sources=managed_inventory.WINDOWS_SOURCES,
                   software_coverage_labels=managed_inventory.SOFTWARE_COVERAGE_LABELS,
                   software_groups=managed_inventory.WINDOWS_SOFTWARE_GROUPS,
                   audit_port_states=managed_audit_report.PORT_STATE, audit_levels=windows_audit.SEVERITY,
                   file_collection_states=windows_audit.FILE_COLLECTION_STATES,
                   audit_coverage_rows=coverage_rows, snapshot_rejection_labels=snapshot_supplement.REJECTION_LABELS,
                   password_fields=windows_audit.PASSWORD_FIELDS,
                   next_page=rows[49]["id"] if len(rows) > 50 else None)


def endpoint_agents_page(request, project_id, user, error=None):
    from .app import context

    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        agents = db.execute("""
            SELECT id, host(asset) AS asset, hostname, platform, windows_version, detected_os, enabled, last_seen
            FROM endpoint_collectors WHERE project_id = %s ORDER BY asset
        """, (project_id,)).fetchall()
    return context(request, "endpoint_agents.html", user=user, agents=agents, error=error)


@router.get("/projects/{project_id}/network/endpoint-agents")
def project_endpoint_agents(request: Request, project_id: UUID, user: User):
    return endpoint_agents_page(request, project_id, user)


@router.post("/projects/{project_id}/network/endpoint-agents")
def package_endpoint_agent(request: Request, project_id: UUID, user: User,
                           csrf: Annotated[str, Form()], asset: Annotated[str, Form(max_length=16)],
                           hostname: Annotated[str, Form(max_length=253)],
                           platform: Annotated[Literal["windows", "linux"], Form()] = "windows"):
    auth.csrf_check(user, csrf)
    if request.url.scheme != "https" and request.url.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise HTTPException(400, "Для получения комплекта агента откройте AuditLedger через HTTPS.")
    try:
        with connect() as db:
            auth.access(db, user, project_id, ("administrator",))
            project = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()
            if project["training"]:
                raise HTTPException(422, "Выберите рабочий проект.")
            agent_id, credential = endpoint_agents.enroll(db, project_id, asset, hostname, platform)
            archive = endpoint_agents.bundle(agent_id, credential, hostname.strip().rstrip("."), platform)
        return Response(archive, media_type="application/zip", headers={
            "Content-Disposition": f'attachment; filename="AuditLedger-Agent-{platform.capitalize()}.zip"',
        })
    except (CatalogError, ValueError) as exc:
        response = endpoint_agents_page(request, project_id, user, str(exc))
        response.status_code = 422
        return response


@router.post("/projects/{project_id}/network/endpoint-agents/{agent_id}/disable")
def disable_endpoint_agent(project_id: UUID, agent_id: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        if not db.execute("""
            UPDATE endpoint_collectors SET enabled = false
            WHERE project_id = %s AND id = %s RETURNING id
        """, (project_id, agent_id)).fetchone():
            raise HTTPException(404, "Агент не найден.")
        db.execute("""
            UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
            WHERE project_id = %s AND collector_id = %s AND status IN ('pending', 'leased', 'ready')
        """, (project_id, agent_id))
    return RedirectResponse(f"/projects/{project_id}/network/endpoint-agents", 303)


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
            available = db.execute("""
                SELECT 1 FROM project_tasks WHERE project_id = %s AND id = %s AND deleted_at IS NULL
            """, (project_id, source["task_id"])).fetchone()
            message = "Для задания уже выполняется запуск." if available else "Исходное задание недоступно."
            raise HTTPException(409, message)
    return RedirectResponse(f"/projects/{project_id}/tasks?operation={queued['id']}#task-result", status_code=303)


@router.get("/projects/{project_id}/network/managed-inventory/{report}/download")
def inventory_download(request: Request, project_id: UUID, report: UUID, user: User,
                       format: Literal["json", "pdf", "html"] = "json", encrypted: bool = False):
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

        return protected_files.download_report(request, render_html(saved), "text/html", f"inventory-{report}.html",
                                               encrypted=encrypted)
    if format == "pdf":
        import subprocess

        from . import managed_audit_report

        try:
            content = managed_audit_report.render_in_worker(saved)
        except (OSError, subprocess.SubprocessError) as exc:
            raise HTTPException(503, "Не удалось подготовить PDF. Снимок доступен в JSON.") from exc
        return protected_files.download_report(request, content, "application/pdf", f"inventory-{report}.pdf",
                                               encrypted=encrypted)
    return protected_files.download_report(request, JSONResponse(saved).body, "application/json",
                                           f"inventory-{report}.json", encrypted=encrypted)


@router.get("/projects/{project_id}/tasks/compare")
def compare_tasks(request: Request, project_id: UUID, user: User,
                  baseline: UUID | None = None, current: UUID | None = None,
                  format: Literal["pdf", "html"] | None = None, encrypted: bool = False):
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
                if encrypted:
                    query += "&encrypted=1"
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
        return protected_files.download_report(request, content, pipeline_report.MEDIA_TYPES[format],
                                               f"auditledger-comparison-{baseline}-{current}.{format}", encrypted=encrypted)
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
    require_server_admin(user)
    return render_settings(request, user)


def render_settings(request, user, *, mirror_error=None, tls_error=None):
    from . import maintenance, server_certificates
    from .app import context
    from .sources import bda, bdu

    with connect() as db:
        catalogs = db.execute("""
            SELECT s.name, s.last_success, s.last_error, r.coverage, r.record_count
            FROM catalog_sources s LEFT JOIN catalog_revisions r ON r.id = s.active_revision
            WHERE s.name IN ('bdu', 'bda', 'cve', 'nvd-cve', 'nvd-cpe', 'nvd-match')
            ORDER BY array_position(ARRAY['bdu','bda','cve','nvd-cve','nvd-cpe','nvd-match'], s.name)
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
        agent_histogram = endpoint_agents.connection_histogram(db)
    tls = server_certificates.status()
    bda_kinds = {key: item[0] for key, item in bda.KINDS.items()} | {"vulnerabilities-software": bda.SOFTWARE_KIND}
    bda_sections = [(label, bda_counts.get(bda_kinds[key], 0)) for key, label in bda.SECTION_LABELS.items()]
    return context(request, "settings.html", user=user, catalogs=catalogs, operations=operations,
                   operation_labels=server_jobs.LABELS, state=maintenance.state(),
                   official_pages={"bdu": bdu.PAGE, "bda": bda.PAGE}, bdu_download=bdu.URL,
                   bda_sections=bda_sections, mirror_error=mirror_error, agent_histogram=agent_histogram,
                   managed_tls=tls, tls_error=tls_error)


@router.post("/settings/certificates/renew")
def renew_server_certificate(request: Request, user: User, csrf: Annotated[str, Form()]):
    from . import server_certificates

    require_server_admin(user)
    auth.csrf_check(user, csrf)
    path = server_certificates.directory()
    if path is None:
        raise HTTPException(409, "Сервер использует внешний сертификат.")
    try:
        server_certificates.rotate(path)
    except (OSError, ValueError) as exc:
        response = render_settings(request, user, tls_error=str(exc) if isinstance(exc, ValueError) else "Ошибка записи сертификата.")
        response.status_code = 422
        return response
    return RedirectResponse("/settings#agent-certificates", 303)


@router.post("/settings/mirror/prepare")
def prepare_mirror(request: Request, user: User, csrf: Annotated[str, Form()]):
    from . import update_mirror

    require_server_admin(user)
    auth.csrf_check(user, csrf)
    try:
        update_mirror.prepare_folders()
    except CatalogError as exc:
        response = render_settings(request, user, mirror_error=str(exc))
        response.status_code = 422
        return response
    return RedirectResponse("/settings#mirror", 303)


def render_security(request, user, *, saved=False, timeout_saved=False, error=None, status=200, change=False,
                    setup_key=None, ticket=None, recovery=None):
    from .app import context

    with connect() as db:
        required = mfa.required(db)
        idle_minutes = auth.idle_minutes(db)
    response = context(request, "server_security.html", user=user, required=required, saved=saved, error=error,
                       change=change, setup_key=setup_key, ticket=ticket, recovery=recovery,
                       timeout_saved=timeout_saved, idle_minutes=idle_minutes,
                       min_idle=auth.MIN_IDLE_MINUTES, max_idle=auth.MAX_IDLE_MINUTES)
    response.status_code = status
    return response


@router.get("/settings/security")
def security_view(request: Request, user: User, saved: bool = False, change: bool = False,
                  timeout_saved: bool = False):
    require_server_admin(user)
    return render_security(request, user, saved=saved, change=change, timeout_saved=timeout_saved)


@router.post("/settings/security/session-timeout")
def security_session_timeout(user: User, csrf: Annotated[str, Form()],
                             minutes: Annotated[int, Form(ge=auth.MIN_IDLE_MINUTES, le=auth.MAX_IDLE_MINUTES)]):
    require_server_admin(user)
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.set_idle_minutes(db, user["id"], minutes)
    return RedirectResponse("/settings/security?timeout_saved=1#session-timeout", 303)


@router.post("/settings/security")
def security_update(request: Request, user: User, csrf: Annotated[str, Form()],
                    mode: Annotated[Literal["required", "optional"], Form()],
                    password: Annotated[str, Form(max_length=256)], otp: Annotated[str, Form(max_length=6)]):
    require_server_admin(user)
    auth.csrf_check(user, csrf)
    try:
        auth.set_mfa_policy(user, mode == "required", password, otp, request.client.host if request.client else "local")
    except HTTPException as exc:
        response = render_security(request, user, error=exc.detail, status=exc.status_code, change=True)
        response.headers.update(exc.headers or {})
        return response
    return RedirectResponse("/settings/security?saved=1", 303)


@router.post("/settings/security/mfa/connect")
def connect_initial_mfa(request: Request, user: User, csrf: Annotated[str, Form()],
                        password: Annotated[str, Form(max_length=256)],
                        otp: Annotated[str, Form(max_length=6)] = "",
                        ticket: Annotated[str, Form(max_length=76)] = ""):
    require_server_admin(user)
    auth.csrf_check(user, csrf)
    if request.url.scheme != "https" and not auth.local_setup(request):
        raise HTTPException(403, "Для подключения MFA откройте AuditLedger по HTTPS или напрямую на сервере.")
    address = request.client.host if request.client else "local"
    try:
        if ticket:
            recovery = auth.confirm_initial_mfa(user, password, otp, ticket, address)
            return render_security(request, user, saved=True, recovery=recovery)
        setup_key, ticket = auth.prepare_initial_mfa(user, password, address)
    except HTTPException as exc:
        response = render_security(request, user, change=True, error=exc.detail, status=exc.status_code,
                                   ticket=ticket if exc.status_code in (401, 422, 429) else None)
        response.headers.update(exc.headers or {})
        return response
    except CatalogError as exc:
        return render_security(request, user, change=True, error=str(exc), status=503)
    return render_security(request, user, change=True, setup_key=setup_key, ticket=ticket)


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


def render_users(request, user, *, search="", page=1, saved=False, error=None, status=200):
    from .app import context

    with connect() as db:
        accounts = db.execute("""
            SELECT id, username, server_admin, must_change_password, disabled_at
            FROM users WHERE strpos(lower(username), lower(%s)) > 0 OR %s = ''
            ORDER BY lower(username), id LIMIT 51 OFFSET %s
        """, (search, search, (page - 1) * 50)).fetchall()
    response = context(request, "server_users.html", user=user, accounts=accounts[:50], search=search,
                       page_number=page, has_more=len(accounts) > 50, saved=saved, error=error)
    response.status_code = status
    return response


@router.get("/settings/users")
def users_view(request: Request, user: User, q: Annotated[str, Query(max_length=64)] = "",
               page: Annotated[int, Query(ge=1)] = 1, saved: bool = False):
    require_server_admin(user)
    return render_users(request, user, search=q.strip(), page=page, saved=saved)


@router.post("/settings/users")
def create_user(request: Request, user: User, csrf: Annotated[str, Form()],
                username: Annotated[str, Form(max_length=64)], password: Annotated[str, Form(max_length=256)],
                confirmation: Annotated[str, Form(max_length=256)],
                role: Annotated[Literal["user", "administrator"], Form()]):
    require_server_admin(user)
    auth.csrf_check(user, csrf)
    if request.url.scheme != "https" and not auth.local_setup(request):
        raise HTTPException(403, "Для выдачи временного пароля откройте AuditLedger по HTTPS или напрямую на сервере.")
    try:
        auth.create_account(user["id"], username.strip(), password, confirmation, role == "administrator")
    except HTTPException as exc:
        return render_users(request, user, error=exc.detail, status=exc.status_code)
    return RedirectResponse("/settings/users?saved=1", 303)


@router.post("/settings/users/{account_id}")
def update_user(request: Request, user: User, account_id: UUID, csrf: Annotated[str, Form()],
                username: Annotated[str, Form(max_length=64)],
                role: Annotated[Literal["user", "administrator"], Form()],
                enabled: Annotated[bool, Form()]):
    require_server_admin(user)
    auth.csrf_check(user, csrf)
    try:
        auth.edit_account(user["id"], account_id, username.strip(), role == "administrator", enabled)
    except HTTPException as exc:
        return render_users(request, user, error=exc.detail, status=exc.status_code)
    return RedirectResponse("/settings/users?saved=1", 303)


@router.post("/settings/update/{kind}")
def queue_update(kind: Literal["bdu", "bda", "cve", "nvd-cve", "nvd-cpe", "nvd-match", "oval", "software"],
                 user: User,
                 csrf: Annotated[str, Form()], package: Annotated[str, Form(max_length=128)] = "",
                 via: Annotated[Literal["default", "mirror", "fstec"], Form()] = "default",
                 profile: Annotated[str, Form(max_length=63)] = ""):
    from . import maintenance, update_mirror

    require_server_admin(user)
    auth.csrf_check(user, csrf)
    if via == "fstec" and (kind != "oval" or package or profile or not maintenance.configured_path("AUDIT_UPDATE_ROOT")):
        raise HTTPException(422, "Источник ФСТЭК доступен только для обновления OVAL.")
    if via == "mirror":
        if package:
            raise HTTPException(422, "Выберите один источник обновления.")
        try:
            directory, trust = update_mirror.connection()
            update_mirror.package(directory, kind, profile or None, trust_dir=trust)
        except (ValueError, OSError) as exc:
            raise HTTPException(422, "Пакет зеркала отсутствует или не прошёл проверку.") from exc
    if via == "default" and (package or kind in {"oval", "software"}) and package not in maintenance.available(kind):
        raise HTTPException(422, "Выберите пакет из каталога обновлений на сервере.")
    with connect() as db:
        payload = {via: True} if via != "default" else {"package": package} if package else {}
        if via == "mirror" and profile:
            payload["profile"] = profile
        server_jobs.enqueue(db, kind, user["id"], payload=payload)
    return RedirectResponse("/settings#update-history" if via == "mirror" else "/settings", 303)
