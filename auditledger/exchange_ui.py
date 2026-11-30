"""Project-scoped pages for offline consolidation and SIEM templates."""

import os
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import RedirectResponse
from psycopg.errors import UniqueViolation

from . import auth, consolidation, export_signature, protected_files, siem
from .db import connect
from .sources.base import CatalogError


router = APIRouter(include_in_schema=False)
User = Annotated[dict, Depends(auth.current_user)]
Prefix = "/projects/{project_id}/network"
Name = Annotated[str, Form(min_length=1, max_length=120, pattern=r"^[^\x00-\x1f\x7f\uFFFE\uFFFF]+$")]
MAX_BATCH_BYTES = 16 * 1024**2


def access(db, user, project_id, allowed=auth.ROLES):
    role = auth.access(db, user, project_id, allowed)
    if db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]:
        raise HTTPException(422, "Для обмена отчётами выберите рабочий проект.")
    return role


def templates_for(db, project):
    return db.execute("""
        SELECT id, name, selection FROM project_siem_templates WHERE project_id = %s ORDER BY lower(name), id
    """, (project,)).fetchall()


def read_template(db, project, template):
    row = db.execute("SELECT * FROM project_siem_templates WHERE project_id = %s AND id = %s",
                     (project, template)).fetchone()
    if row is None:
        raise HTTPException(404, "Шаблон SIEM не найден.")
    return row


@router.get(Prefix + "/consolidation")
def consolidation_page(request: Request, user: User, project_id: UUID, report: UUID | None = None,
                       before: UUID | None = None, origin: UUID | None = None,
                       segment: Annotated[str, Query(max_length=36)] = "",
                       imported: Literal["added", "duplicate"] | None = None):
    try:
        segment_id = UUID(segment) if segment else None
    except ValueError as exc:
        raise HTTPException(422, "Укажите UUID сегмента.") from exc
    return render_consolidation(request, user, project_id, report=report, before=before, origin=origin,
                                segment=segment_id, imported=imported)


def render_consolidation(request, user, project, *, report=None, before=None, origin=None, segment=None,
                         imported=None, error=None):
    from .app import context

    with connect() as db:
        role = access(db, user, project)
        origins = db.execute("""
            SELECT o.origin_project, o.label, o.public_key, o.enabled, count(r.id) AS reports
            FROM project_exchange_origins o LEFT JOIN project_exchange_reports r USING (project_id, origin_project)
            WHERE o.project_id = %s GROUP BY o.origin_project, o.label, o.public_key, o.enabled
            ORDER BY lower(o.label), o.origin_project
        """, (project,)).fetchall()
        edit = None
        if origin is not None:
            access(db, user, project, ("administrator",))
            edit = next((entry for entry in origins if entry["origin_project"] == origin), None)
            if edit is None:
                raise HTTPException(404, "Сегмент не найден.")
        rows = db.execute("""
            SELECT r.id, r.title, r.finished_at, r.imported_at, r.nodes, r.received, r.findings, o.label
            FROM project_exchange_reports r JOIN project_exchange_origins o USING (project_id, origin_project)
            WHERE r.project_id = %s AND (%s::uuid IS NULL OR r.origin_project = %s)
              AND (%s::uuid IS NULL OR (r.imported_at, r.id) < (
                SELECT imported_at, id FROM project_exchange_reports WHERE project_id = %s AND id = %s
            ))
            ORDER BY r.imported_at DESC, r.id DESC LIMIT 51
        """, (project, segment, segment, before, project, before)).fetchall()
        selected = None
        if report:
            selected = db.execute("""
                SELECT r.id, r.payload, r.signer, r.digest, r.imported_at, o.label FROM project_exchange_reports r
                JOIN project_exchange_origins o USING (project_id, origin_project)
                WHERE r.project_id = %s AND r.id = %s
            """, (project, report)).fetchone()
            if selected is None:
                raise HTTPException(404, "Импортированный отчёт не найден.")
            selected["report"] = consolidation.Report.model_validate(selected.pop("payload"))
        profiles = templates_for(db, project)
    response = context(request, "consolidation.html", user=user, role=role, origins=origins, edit=edit,
                       selected=selected, rows=rows[:50], more=rows[49]["id"] if len(rows) > 50 else None,
                       profiles=profiles, error=error, imported=imported, max_batch=siem.MAX_BATCH, segment=segment)
    if error:
        response.status_code = 422
    return response


@router.post(Prefix + "/consolidation/origins")
def save_origin(project_id: UUID, user: User, csrf: Annotated[str, Form()], origin_project: Annotated[UUID, Form()],
                label: Name, public_key: Annotated[str, Form(pattern=r"^[0-9a-f]{64}$")],
                enabled: Annotated[bool, Form()] = False):
    auth.csrf_check(user, csrf)
    with connect() as db:
        access(db, user, project_id, ("administrator",))
        if not label.strip():
            raise HTTPException(422, "Укажите название сегмента.")
        db.execute("""
            INSERT INTO project_exchange_origins(project_id, origin_project, label, public_key, enabled)
            VALUES (%s, %s, %s, %s, %s) ON CONFLICT (project_id, origin_project) DO UPDATE
            SET label = EXCLUDED.label, public_key = EXCLUDED.public_key, enabled = EXCLUDED.enabled
        """, (project_id, origin_project, label.strip(), public_key, enabled))
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES (%s, %s, 'consolidation_origin_saved', %s)
        """, (project_id, user["id"], origin_project))
    return RedirectResponse(f"/projects/{project_id}/network/consolidation#sources", 303)


@router.post(Prefix + "/consolidation/import")
def import_package(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                   package: Annotated[UploadFile, File()]):
    auth.csrf_check(user, csrf)
    try:
        with connect() as db:
            access(db, user, project_id, auth.WRITERS)
            data = package.file.read(consolidation.MAX_PACKAGE + 1)
            envelope = consolidation.decode(data)
            report_id, duplicate = consolidation.accept(db, project_id, user["id"], envelope, len(data))
    except CatalogError as exc:
        return render_consolidation(request, user, project_id, error=str(exc))
    state = "duplicate" if duplicate else "added"
    return RedirectResponse(f"/projects/{project_id}/network/consolidation?report={report_id}&imported={state}#imported-run",
                            303)


@router.get("/projects/{project_id}/tasks/reports/{run_id}/package")
def export_package(project_id: UUID, run_id: UUID, user: User):
    with connect() as db:
        access(db, user, project_id, auth.WRITERS)
        key_path = os.getenv("AUDIT_CONSOLIDATION_SIGNING_KEY")
        if not key_path or not Path(key_path).is_absolute():
            raise HTTPException(503, "На сервере сегмента требуется настроить закрытый ключ обмена.")
        try:
            report = consolidation.local_report(db, project_id, run_id)
            key = export_signature.load_private_key(Path(key_path))
            data = consolidation.encode(report, key)
        except OSError as exc:
            raise HTTPException(503, "Закрытый ключ обмена недоступен службе AuditLedger.") from exc
        except CatalogError as exc:
            raise HTTPException(422, str(exc)) from exc
    return protected_files.download(data, "application/json", f"auditledger-segment-{run_id}.json")


@router.get(Prefix + "/siem-templates")
def template_page(request: Request, project_id: UUID, user: User, edit: UUID | None = None):
    return render_templates(request, project_id, user, edit)


def render_templates(request, project, user, edit=None, draft=None, error=None):
    from .app import context

    with connect() as db:
        role = access(db, user, project)
        if edit:
            access(db, user, project, ("administrator",))
            saved = read_template(db, project, edit)
            if draft is None:
                draft = saved
        profiles = templates_for(db, project)
    if draft is None:
        draft = {"selection": "all", "titles": True, "references_enabled": True}
    response = context(request, "siem_templates.html", user=user, role=role, edit=edit, profiles=profiles,
                       draft=draft, error=error, selections=siem.SELECTIONS)
    if error:
        response.status_code = 422
    return response


@router.post(Prefix + "/siem-templates")
@router.post(Prefix + "/siem-templates/{template_id}")
def save_template(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                  name: Name, selection: Annotated[siem.Selection, Form()],
                  titles: Annotated[bool, Form()] = False, references_enabled: Annotated[bool, Form()] = False,
                  diagnostics: Annotated[bool, Form()] = False, policies: Annotated[bool, Form()] = False,
                  template_id: UUID | None = None):
    auth.csrf_check(user, csrf)
    draft = dict(name=name.strip(), selection=selection, titles=titles, references_enabled=references_enabled,
                 diagnostics=diagnostics, policies=policies)
    try:
        with connect() as db:
            access(db, user, project_id, ("administrator",))
            if not draft["name"]:
                return render_templates(request, project_id, user, template_id, draft, "Введите название шаблона.")
            values = tuple(draft.values())
            if template_id:
                row = db.execute("""
                    UPDATE project_siem_templates SET name = %s, selection = %s, titles = %s,
                        references_enabled = %s, diagnostics = %s, policies = %s, updated_at = now()
                    WHERE project_id = %s AND id = %s RETURNING id
                """, (*values, project_id, template_id)).fetchone()
                if row is None:
                    raise HTTPException(404, "Шаблон SIEM не найден.")
            else:
                row = db.execute("""
                    INSERT INTO project_siem_templates(project_id, name, selection, titles, references_enabled,
                        diagnostics, policies) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id
                """, (project_id, *values)).fetchone()
            db.execute("""
                INSERT INTO audit_events(project_id, user_id, event, object_id)
                VALUES (%s, %s, 'siem_template_saved', %s)
            """, (project_id, user["id"], row["id"]))
    except UniqueViolation:
        return render_templates(request, project_id, user, template_id, draft, "Название шаблона уже занято.")
    return RedirectResponse(f"/projects/{project_id}/network/siem-templates", 303)


@router.get("/projects/{project_id}/tasks/reports/{run_id}/siem")
def export_local_siem(project_id: UUID, run_id: UUID, user: User, template: UUID):
    with connect() as db:
        access(db, user, project_id)
        profile = read_template(db, project_id, template)
        try:
            report = consolidation.local_report(db, project_id, run_id)
        except CatalogError as exc:
            raise HTTPException(422, str(exc)) from exc
    return siem_response(project_id, profile, [report])


@router.get(Prefix + "/consolidation/siem")
def export_imported_siem(project_id: UUID, user: User, template: UUID,
                         bundle: Annotated[list[UUID], Query(min_length=1, max_length=siem.MAX_BATCH)]):
    ids = sorted(set(bundle))
    with connect() as db:
        access(db, user, project_id)
        profile = read_template(db, project_id, template)
        limits = db.execute("""
            SELECT count(*) AS reports, sum(payload_size) AS bytes, sum(findings) AS findings
            FROM project_exchange_reports WHERE project_id = %s AND id = ANY(%s)
        """, (project_id, ids)).fetchone()
        if limits["reports"] != len(ids):
            raise HTTPException(404, "Один из выбранных отчётов не найден.")
        if limits["bytes"] > MAX_BATCH_BYTES or limits["findings"] > consolidation.MAX_FINDINGS:
            raise HTTPException(422, "Слишком большой набор. Выберите меньше отчётов.")
        rows = db.execute("""
            SELECT payload FROM project_exchange_reports WHERE project_id = %s AND id = ANY(%s)
            ORDER BY finished_at, origin_project, origin_run
        """, (project_id, ids)).fetchall()
    return siem_response(project_id, profile, [consolidation.Report.model_validate(row["payload"]) for row in rows])


def siem_response(project, profile, reports):
    try:
        data = siem.render(project, profile, reports)
    except CatalogError as exc:
        raise HTTPException(422, str(exc)) from exc
    return protected_files.download(data, "application/xml", f"auditledger-siem-{profile['id']}.xml")
