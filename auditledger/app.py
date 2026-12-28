import asyncio
import csv
import hmac
import io
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from threading import BoundedSemaphore
from typing import Annotated, Literal
from urllib.parse import urlencode
from uuid import UUID

import psycopg
from psycopg import sql
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from psycopg.types.json import Jsonb
from pydantic import BeforeValidator, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import applicability, applicability_demo, auth, http_settings, network, network_monitor, node_sources
from . import catalog_browser, consolidation, coverage, device_roles, exchange_ui, managed_inventory, mfa, remediation
from . import nmap_diagnostics, oval, oval_compare, oval_evaluator, oval_export, oval_windows_facts, packet_capture
from . import folder_snapshots, node_identity, protected_files, queue, segmentation, snapshot_storage, topology
from . import endpoint_agents
from .db import ROOT, DatabaseUnavailable, connect
from .device_roles import LABELS as DEVICE_LABELS
from . import server_ui
from .model import AssetInput, CompleteCall, LeaseCall, RunInput, Snapshot, WorkerCall, canonical, sha256
from .sources.base import CatalogError


MAX_BODY = 256 * 1024
User = Annotated[dict, Depends(auth.current_user)]
CSRF = Annotated[str | None, Header(alias="X-CSRF-Token")]


def database_unavailable_response():
    return JSONResponse({"detail": "База данных временно недоступна. Повторите запрос."},
                        status_code=503, headers={"Retry-After": "3"})


@asynccontextmanager
async def lifespan(_app):
    try:
        yield
    finally:
        await run_in_threadpool(packet_capture.shutdown)


# Preserve the published multipart file format across FastAPI versions.
BinaryUpload = Annotated[UploadFile, File(json_schema_extra={"format": "binary"})]


app = FastAPI(title="AuditLedger", version="0.1.1", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=http_settings.allowed_hosts(), www_redirect=False)
app.mount("/static", StaticFiles(directory=ROOT / "auditledger/static"), name="static")
app.include_router(server_ui.router)
app.include_router(exchange_ui.router)
templates = Jinja2Templates(directory=ROOT / "auditledger/templates")
templates.env.globals["report_encryption_available"] = protected_files.report_encryption_available
templates.env.globals["report_encryption_required"] = protected_files.report_encryption_required
templates.env.globals["labels"] = {
    "queued": "В очереди", "running": "Выполняется", "cancel_requested": "Отменяется",
    "cancelled": "Отменено", "completed": "Завершено", "partial": "Неполное", "failed": "Сбой",
    "detected": "Обнаружено", "not_detected": "Не обнаружено", "not_applicable": "Неприменимо",
    "unknown": "Нет данных", "error": "Ошибка", "skipped": "Пропущено",
    "condition_met": "Условие найдено", "condition_not_met": "Условие отсутствует",
    "platform_mismatch": "Другая платформа", "missing_fact": "Факт отсутствует в снимке",
    "fact_unavailable": "Источник факта недоступен", "fact_denied": "Отказ в доступе",
    "collection_error": "Ошибка сбора", "rule_disabled": "Правило отключено",
}
PACK = queue.load_pack()
NETWORK_SOURCES = {"nmap": "Nmap", "wireshark": "Wireshark · сводка захвата",
                   "wireshark-ipv4": "Wireshark · IPv4", "wireshark-ipv6": "Wireshark · IPv6",
                   "zeek-conn": "Zeek conn.log", "osquery": "osquery · инвентарь",
                   "managed-inventory": "Сетевая инвентаризация", "inventory-registry": "Реестры узлов",
                   "audit-discovery": "Обнаружение в задании «Аудит»", "audit-connection": "Подключение сервера AuditLedger",
                   "folder-snapshot": "Подписанный снимок Windows",
                   "node-reports": "Отчёты узлов",
                   "network-summary": "Настроенные источники из сводки сети"}
NetworkSource = Literal['nmap', 'wireshark', 'wireshark-ipv4', 'wireshark-ipv6', 'zeek-conn', 'osquery']
AnalysisTool = Literal['nmap', 'wireshark']
AnalysisSource = Literal['nmap', 'wireshark', 'wireshark-ipv4', 'wireshark-ipv6']
ANALYSIS_SOURCES = {"nmap": ("nmap",), "wireshark": ("wireshark", "wireshark-ipv4", "wireshark-ipv6")}
EmptyFilter = BeforeValidator(lambda value: None if value == "" else value)
AnalysisPort = Annotated[Annotated[int, Field(ge=1, le=65535)] | None, EmptyFilter]
AnalysisPacketCount = Annotated[Annotated[int, Field(ge=0)] | None, EmptyFilter]
ManualRole = Literal['auto', 'workstation', 'server', 'switch', 'firewall', 'unknown']


class RequestGuard:
    def __init__(self, inner, *, worker_only=False):
        self.inner = inner
        self.worker_only = worker_only
        self.require_tls = not worker_only and bool(http_settings.certificate_files()[0])
        self.package_slots = BoundedSemaphore(2)
        self.agent_waiters = BoundedSemaphore(24)

    async def claim_package_slot(self, agent_upload):
        if self.package_slots.acquire(blocking=False):
            return True
        if not agent_upload or not self.agent_waiters.acquire(blocking=False):
            return False
        # Кратковременные всплески запросов могут ожидать после аутентификации. Читать тело запроса могут только активные загрузки.
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 5
        try:
            while loop.time() < deadline:
                await asyncio.sleep(0.025)
                if self.package_slots.acquire(blocking=False):
                    return True
            return False
        finally:
            self.agent_waiters.release()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.inner(scope, receive, send)
            return

        async def secure_send(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                state = scope.get("state", {})
                scripts = b""
                if state.get("portal_scripts"):
                    scripts = b"; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'"
                elif state.get("session_script"):
                    scripts = b"; script-src 'self'; connect-src 'self'"
                elif state.get("page_scripts"):
                    scripts = b"; script-src 'self'"
                if not any(name == b"referrer-policy" for name, _ in headers):
                    # Сохранять Origin при отправке форм с тем же источником для последующей проверки.
                    headers.append((b"referrer-policy", b"same-origin"))
                message["headers"] = [
                    *headers,
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
                    (b"content-security-policy",
                     b"default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; "
                     b"base-uri 'none'; frame-ancestors 'none'" + scripts),
                ]
            await send(message)

        if self.require_tls and scope.get("scheme") != "https":
            await JSONResponse({"detail": "Требуется HTTPS."}, 400)(scope, receive, secure_send)
            return

        internal = scope["path"].startswith("/internal/v1/")
        if (self.worker_only and not internal) or (self.require_tls and internal):
            await JSONResponse({"detail": "Страница не найдена."}, 404)(scope, receive, secure_send)
            return

        if scope["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            if not internal:
                headers = Request(scope).headers
                origins = headers.getlist("origin")
                expected = f"{scope['scheme']}://{headers.get('host', '')}"
                if headers.get("sec-fetch-site") == "cross-site" or (origins and origins != [expected]):
                    await JSONResponse({"detail": "Недопустимый источник запроса"}, 403)(scope, receive, secure_send)
                    return
            path = scope["path"].split("/")
            package_upload = (scope["method"] == "POST" and len(path) == 6 and path[1] == "projects"
                              and path[3:] == ["network", "consolidation", "import"])
            agent_upload = (scope["method"] == "POST" and len(path) == 6
                            and scope["path"].startswith(endpoint_agents.RESULT_PREFIX))
            body_limit = (consolidation.MAX_PACKAGE + 32 * 1024 if package_upload else
                          folder_snapshots.MAX_BYTES if agent_upload else MAX_BODY)
            lengths = [value for key, value in scope.get("headers", ()) if key == b"content-length"]
            if lengths:
                if len(lengths) != 1 or not 0 < len(lengths[0]) <= 20 or not lengths[0].isdigit():
                    await JSONResponse({"detail": "Недопустимый размер запроса"}, 400)(scope, receive, secure_send)
                    return
                if int(lengths[0]) > body_limit:
                    await JSONResponse({"detail": "Запрос слишком велик"}, 413)(scope, receive, secure_send)
                    return
            if package_upload or agent_upload:
                try:
                    authenticate = endpoint_agents.authenticate if agent_upload else auth.current_user
                    await run_in_threadpool(authenticate, Request(scope))
                except endpoint_agents.RETRYABLE_DATABASE_ERRORS:
                    await database_unavailable_response()(scope, receive, secure_send)
                    return
                except HTTPException as exc:
                    await JSONResponse({"detail": exc.detail}, exc.status_code, headers=exc.headers)(
                        scope, receive, secure_send)
                    return
                if not await self.claim_package_slot(agent_upload):
                    await JSONResponse({"detail": "Сервер обрабатывает другие пакеты. Повторите позже."}, 503,
                                       headers={"Retry-After": "5"})(scope, receive, secure_send)
                    return
            try:
                await self.read_and_forward(scope, receive, secure_send, body_limit, 120 if package_upload or agent_upload else 30)
            finally:
                if package_upload or agent_upload:
                    self.package_slots.release()
        else:
            await self.inner(scope, receive, secure_send)

    async def read_and_forward(self, scope, receive, send, limit, timeout):
        body = bytearray()
        try:
            async with asyncio.timeout(timeout):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > limit:
                        await JSONResponse({"detail": "Запрос слишком велик"}, 413)(scope, receive, send)
                        return
                    body.extend(chunk)
                    if not message.get("more_body"):
                        break
        except TimeoutError:
            await JSONResponse({"detail": "Истекло время получения запроса"}, 408)(scope, receive, send)
            return
        payload = bytes(body)
        del body

        async def replay():
            nonlocal payload
            if payload is not None:
                message = {"type": "http.request", "body": payload, "more_body": False}
                payload = None
                return message
            return await receive()

        await self.inner(scope, replay, send)


application = RequestGuard(app)
worker_application = RequestGuard(app, worker_only=True)


async def agent_application(scope, receive, send):
    path = scope.get("path", "")
    if path != endpoint_agents.POLL_PATH and not path.startswith(endpoint_agents.RESULT_PREFIX):
        await JSONResponse({"detail": "Страница не найдена."}, 404)(scope, receive, send)
        return
    await application(scope, receive, send)


def context(request, page, **fields):
    user = fields.get("user")
    if user and "session_seconds_left" in user:
        request.state.session_script = True
    project_id = request.path_params.get("project_id")
    if project_id and fields.get("user") and "project" not in fields:
        with connect() as db:
            fields["project"] = db.execute(
                "SELECT id, name, training FROM projects WHERE id = %s", (project_id,),
            ).fetchone()
    if fields.get("project"):
        request.state.portal_scripts = True
    return templates.TemplateResponse(request, page, fields)


def home_user(request):
    try:
        return auth.current_user(request)
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
        return None


def project_page(request, user, project_id, message=None):
    with connect() as db:
        role = auth.access(db, user, project_id)
        project = db.execute("SELECT * FROM projects WHERE id = %s", (project_id,)).fetchone()
        assets = db.execute("SELECT * FROM assets WHERE project_id = %s ORDER BY created_at DESC LIMIT 100",
                            (project_id,)).fetchall()
        runs = db.execute("""
            SELECT r.id, r.status, r.created_at, a.label FROM runs r JOIN assets a ON a.id = r.asset_id
            WHERE r.project_id = %s ORDER BY r.created_at DESC, r.id LIMIT 50
        """, (project_id,)).fetchall()
        sources = db.execute("""
            SELECT s.*, r.record_count, r.coverage FROM catalog_sources s
            LEFT JOIN catalog_revisions r ON r.id = s.active_revision ORDER BY s.name
        """).fetchall()
        graph = None if project["training"] else project_topology(db, project_id)[0]
        counters = None if project["training"] else db.execute("""
            SELECT
                (SELECT count(*) FROM server_operations
                    WHERE project_id = %(project)s AND status IN ('queued', 'running')) AS active,
                (SELECT count(*) FROM remediation_tracking WHERE project_id = %(project)s) AS deadlines,
                (SELECT count(*) FROM project_exchange_reports WHERE project_id = %(project)s) AS imported
        """, {"project": project_id}).fetchone()
    return context(request, "project.html", project=project, assets=assets, runs=runs, sources=sources,
                   graph=graph, source_labels=NETWORK_SOURCES, device_labels=DEVICE_LABELS, role=role,
                   can_write=role in auth.WRITERS, user=user, message=message, counters=counters,
                   catalog_names=catalog_browser.NAMES)


def detail(db, project_id, run_id):
    run = db.execute("""
        SELECT r.id, r.project_id, r.asset_id, r.snapshot_id, r.status, r.created_at, r.completed_at,
            r.operation, r.origin_run_id,
            r.engine_version, r.rule_sha256, r.rule_pack->>'version' AS rule_pack_version,
            r.source_revisions, a.label, s.sha256 AS snapshot_sha256, s.captured_at,
            s.body->>'platform' AS platform, s.body->>'os_release' AS os_release,
            s.body->>'architecture' AS architecture, s.body->>'collector' AS collector
        FROM runs r JOIN assets a ON a.id = r.asset_id JOIN snapshots s ON s.id = r.snapshot_id
        WHERE r.project_id = %s AND r.id = %s
    """, (project_id, run_id)).fetchone()
    if run is None:
        raise HTTPException(404, "Обследование не найдено")
    run["results"] = db.execute("""
        SELECT res.rule_id, res.rule_version, res.status, res.reason, res.confidence, res.severity,
            res.actual, res.expected, spec.item->>'title' AS title,
            spec.item->>'remediation' AS remediation, spec.item->'references' AS references,
            CASE WHEN e.rule_id IS NOT NULL THEN jsonb_build_object(
                'source', e.source, 'method', e.method, 'observed_at', e.observed_at,
                'sha256', e.sha256, 'fragment', e.fragment, 'redacted', e.redacted
            ) END AS evidence
        FROM results res JOIN runs r ON r.id = res.run_id
        JOIN LATERAL jsonb_array_elements(r.rule_pack->'rules') AS spec(item)
            ON spec.item->>'id' = res.rule_id
        LEFT JOIN evidence e ON (e.run_id, e.rule_id) = (res.run_id, res.rule_id)
        WHERE res.run_id = %s ORDER BY res.rule_id
    """, (run_id,)).fetchall()
    run["attempts"] = db.execute("""
        SELECT fencing_token, state, started_at, completed_at FROM attempts
        WHERE run_id = %s ORDER BY fencing_token
    """, (run_id,)).fetchall()
    return run


def insert_asset(db, project_id, user_id, payload):
    label = payload.label.strip()
    if not label:
        raise HTTPException(422, "Введите название актива")
    asset = db.execute("INSERT INTO assets(project_id, label) VALUES (%s, %s) RETURNING id, label",
                       (project_id, label)).fetchone()
    db.execute("""
        INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES (%s, %s, 'asset_created', %s)
    """, (project_id, user_id, asset["id"]))
    return asset


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return RedirectResponse("/static/icons/ledger.svg", status_code=308)


@app.get("/readyz")
def readiness():
    try:
        snapshot_storage.load_key()
        protected_files.export_command()
        with connect() as db:
            db.execute("SELECT name FROM catalog_sources LIMIT 1").fetchone()
            have_factors = db.execute("SELECT 1 FROM account_mfa LIMIT 1").fetchone()
            mfa.load_key(needed=mfa.required(db) or have_factors is not None)
    except (KeyError, psycopg.Error, OSError, CatalogError):
        return JSONResponse({"status": "unavailable"}, 503)
    return {"status": "ready"}


@app.get("/")
def home(request: Request, session: Literal["expired"] | None = None):
    user = home_user(request)
    if user is None:
        if session == "expired":
            response = login_form(request, message="Сеанс завершён. Войдите снова.")
            clear_session_cookie(request, response)
            return response
        return login_form(request)
    if user["must_change_password"]:
        return RedirectResponse("/account", 303)
    if user["mfa_state"] == "pending":
        return RedirectResponse("/account/mfa", 303)
    return workspace_home(request, user)


def workspace_home(request, user, *, assembly=False, project_error=None):
    with connect() as db:
        projects = visible_projects(db, user)
        runs = db.execute("""
            SELECT r.id, r.project_id, r.status, r.created_at, a.label, p.name AS project_name
            FROM runs r
            LEFT JOIN memberships m ON m.project_id = r.project_id AND m.user_id = %s
            JOIN projects p ON p.id = r.project_id
            JOIN assets a ON a.id = r.asset_id
            WHERE m.user_id IS NOT NULL OR %s ORDER BY r.created_at DESC, r.id LIMIT 6
        """, (user["id"], auth.shared_projects())).fetchall()
    request.state.portal_scripts = True
    return context(request, "home.html", user=user, projects=projects, runs=runs, assembly=assembly,
                   project_error=project_error)


@app.post("/projects", include_in_schema=False)
def create_workspace_project(request: Request, user: User, csrf: Annotated[str, Form()],
                             name: Annotated[str, Form(max_length=120)],
                             kind: Annotated[Literal["work", "training"], Form()] = "work"):
    server_ui.require_server_admin(user)
    auth.csrf_check(user, csrf)
    name = name.strip()
    if not name or any(ord(char) < 32 or ord(char) == 127 for char in name):
        response = workspace_home(request, user, project_error="Введите название проекта.")
        response.status_code = 422
        return response
    with connect() as db:
        auth.lock_user_administration(db, user["id"])
        project_id = auth.create_project(db, name, user["id"], training=kind == "training")
    return RedirectResponse(f"/projects/{project_id}", 303)


@app.get("/login", include_in_schema=False)
def login_page():
    return RedirectResponse("/", status_code=303)


def login_form(request, message=None):
    request.state.portal_scripts = True
    return context(request, "login.html", message=message)


@app.post("/login")
def login(request: Request, username: Annotated[str, Form()], password: Annotated[str, Form()],
          otp: Annotated[str, Form(max_length=32)] = ""):
    wants_json = request.headers.get("accept") == "application/json"
    try:
        token, location = auth.login(username, password, request.client.host if request.client else "local",
                                     allow_setup=auth.local_setup(request), secure_transport=request.url.scheme == "https",
                                     otp=otp)
    except HTTPException as exc:
        if wants_json:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        response = login_form(request, message=exc.detail)
        response.status_code = exc.status_code
        response.headers.update(exc.headers or {})
        return response
    response = JSONResponse({"location": location}) if wants_json else RedirectResponse(location, 303)
    cookie = auth.session_cookie(request)
    response.set_cookie(cookie, token, httponly=True, samesite="strict", max_age=auth.SESSION_SECONDS,
                        secure=cookie == auth.SECURE_COOKIE)
    if cookie == auth.SECURE_COOKIE and auth.COOKIE in request.cookies:
        response.delete_cookie(auth.COOKIE, httponly=True, samesite="strict", secure=True)
    return response


@app.get("/welcome", include_in_schema=False)
def welcome(request: Request):
    user = home_user(request)
    if user is None:
        return RedirectResponse("/", 303)
    if user["must_change_password"]:
        return RedirectResponse("/account", 303)
    if user["mfa_state"] == "pending":
        return RedirectResponse("/account/mfa", 303)
    return workspace_home(request, user, assembly=True)


@app.post("/logout")
def logout(request: Request, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    auth.end_session(user["id"], request.cookies[auth.session_cookie(request)])
    return signed_out(request)


@app.get("/session/activity", include_in_schema=False)
def session_status(request: Request):
    user = auth.session_user(request, touch=False, csrf=request.headers.get("x-csrf-token", ""))
    return {"seconds_left": user["session_seconds_left"]}


@app.post("/session/activity", include_in_schema=False)
def session_activity(request: Request, csrf: Annotated[str, Form()]):
    user = auth.session_user(request, csrf=csrf)
    return {"seconds_left": user["session_seconds_left"]}


def signed_out(request):
    response = RedirectResponse("/", 303)
    clear_session_cookie(request, response)
    return response


def clear_session_cookie(request, response):
    cookie = auth.session_cookie(request)
    response.delete_cookie(cookie, httponly=True, samesite="strict", secure=cookie == auth.SECURE_COOKIE)


def account_page(request, user, message=None, status_code=200):
    with connect() as db:
        mfa_required = user["administrator"] and mfa.required(db)
        sessions = db.execute("""
            SELECT count(*) AS total FROM sessions WHERE user_id = %s AND expires_at > now()
              AND last_seen_at > now() - make_interval(mins => %s)
        """, (user["id"], auth.idle_minutes(db))).fetchone()["total"]
        events = db.execute("""
            SELECT event, created_at FROM audit_events
            WHERE user_id = %s AND project_id IS NULL AND event = ANY(%s)
            ORDER BY created_at DESC, id DESC LIMIT 30
        """, (user["id"], list(auth.ACCOUNT_EVENTS))).fetchall()
    response = context(request, "account.html", user=user, sessions=sessions, events=events,
                       event_labels=auth.ACCOUNT_EVENTS, message=message, mfa_required=mfa_required)
    response.status_code = status_code
    return response


@app.get("/account")
def account_view(request: Request, user: User):
    return account_page(request, user)


def mfa_page(request, user, message=None, status_code=200):
    response = context(request, "mfa.html", user=user, message=message)
    response.status_code = status_code
    return response


@app.get("/account/mfa")
def enroll_mfa_view(request: Request, user: User):
    if user["mfa_state"] != "pending":
        return RedirectResponse("/account", 303)
    return mfa_page(request, user)


@app.post("/account/mfa")
def enroll_mfa(request: Request, user: User, csrf: Annotated[str, Form()],
               otp: Annotated[str, Form(max_length=6)]):
    auth.csrf_check(user, csrf)
    if user["mfa_state"] != "pending":
        raise HTTPException(403, "Для активации требуется отдельный сеанс настройки MFA.")
    auth.consume_attempt(user["username"], request.client.host if request.client else "local", "enrollment:")
    if not mfa.activate(user, otp):
        with connect() as db:
            auth.record_event(db, user["id"], "mfa_failed")
        return mfa_page(request, user, "Код неверен или срок настройки истёк.", 422)
    return signed_out(request)


@app.post("/account/sessions")
def revoke_account_sessions(request: Request, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    auth.end_session(user["id"])
    return signed_out(request)


@app.post("/account/mfa/disable", include_in_schema=False)
def disable_account_mfa(request: Request, user: User, csrf: Annotated[str, Form()],
                        password: Annotated[str, Form(max_length=256)], otp: Annotated[str, Form(max_length=6)]):
    auth.csrf_check(user, csrf)
    try:
        auth.disable_account_mfa(user, password, otp, request.client.host if request.client else "local")
    except HTTPException as exc:
        response = account_page(request, user, message=exc.detail, status_code=exc.status_code)
        response.headers.update(exc.headers or {})
        return response
    return signed_out(request)


@app.post("/account/password")
def update_account_password(request: Request, user: User, csrf: Annotated[str, Form()],
                            current: Annotated[str, Form()], new: Annotated[str, Form()],
                            confirmation: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    try:
        auth.change_password(user, current, new, confirmation, request.client.host if request.client else "local")
    except HTTPException as exc:
        response = account_page(request, user, message=exc.detail, status_code=exc.status_code)
        response.headers.update(exc.headers or {})
        return response
    return signed_out(request)


@app.get("/projects/{project_id}")
def project_view(request: Request, project_id: UUID, user: User):
    return project_page(request, user, project_id)


def network_page(request, project_id, user, message=None):
    with connect() as db:
        role = auth.access(db, user, project_id)
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
        reports = db.execute("""
            SELECT source, sha256, summary, created_at FROM network_observations
            WHERE project_id = %s ORDER BY created_at DESC, id LIMIT 20
        """, (project_id,)).fetchall()
    return context(request, "network.html", project_id=project_id, user=user,
                   can_write=not training and role in auth.WRITERS, reports=reports, message=message,
                   source_labels=NETWORK_SOURCES)


@app.get("/projects/{project_id}/network")
def network_view(request: Request, project_id: UUID, user: User):
    return network_page(request, project_id, user)


def project_observations(db, project_id, *, history=False):
    selection = "SELECT" if history else "SELECT DISTINCT ON (source)"
    ordering = "created_at, id" if history else "source, created_at DESC, id DESC"
    reports = db.execute(f"""
        {selection} id, source, summary, created_at
        FROM network_observations
        WHERE project_id = %s AND source IN ('nmap', 'wireshark-ipv4', 'wireshark-ipv6', 'zeek-conn')
        ORDER BY {ordering}
    """, (project_id,)).fetchall()
    inventory = db.execute("""
        SELECT DISTINCT ON (host->>'address') id, host, created_at,
               min(created_at) OVER (PARTITION BY host->>'address') AS first_seen
        FROM network_observations CROSS JOIN LATERAL jsonb_array_elements(summary->'hosts') AS h(host)
        WHERE project_id = %s AND source = 'osquery'
        ORDER BY host->>'address', created_at DESC, id DESC
    """, (project_id,)).fetchall()
    if inventory:
        reports.append({"source": "osquery", "id": None, "created_at": max(row["created_at"] for row in inventory),
                        "summary": {"hosts": [{**row["host"], "first_seen": row["first_seen"], "monitor_evidence": {
                            "id": str(row["id"]), "at": row["created_at"].isoformat(),
                        }} for row in inventory]}})
    managed = managed_inventory.latest_hosts(db, project_id, include_offline=False)
    if managed:
        reports.append({
            "source": "managed-inventory", "id": None,
            "created_at": max(row["captured_at"] for row in managed),
            "summary": {"hosts": [{
                "address": row["address"], "first_seen": row["first_seen"],
                "roles": [row["role"]] if row["role"] in ("server", "workstation") else [],
                "identities": [("name", row["hostname"])],
                "monitor_evidence": {"id": str(row["id"]), "at": row["captured_at"].isoformat()},
            } for row in managed]},
        })
    return reports


def topology_inventory(db, project_id, latest):
    feeds = db.execute("""
        SELECT hosts, imported_at FROM network_inventory_feeds WHERE project_id = %s
    """, (project_id,)).fetchall()
    registered = []
    for feed in feeds:
        for address, entries in feed["hosts"].items():
            names = {entry["hostname"] for entry in entries if entry.get("hostname")}
            roles = set().union(*(device_roles.windows_roles(entry.get("os", ""))
                                  or device_roles.osquery_roles("", entry.get("os", "")) for entry in entries))
            registered.append({"address": address, "first_seen": feed["imported_at"],
                               "identities": [("name", name) for name in sorted(names)],
                               "roles": sorted(roles)})
    runs = db.execute("""
        SELECT coalesce(finished_at, started_at, created_at) AS captured_at,
               coalesce(started_at, created_at) AS began_at,
               result #> '{managed_inventory,hosts}' AS hosts, result #> '{managed_inventory,services}' AS services,
               result #> '{managed_inventory,outcomes}' AS outcomes
        FROM server_operations WHERE project_id = %s AND kind = 'task' AND payload->>'mode' = 'managed_inventory'
          AND status = 'completed'
          AND (result->'managed_inventory' ?| ARRAY['hosts', 'services'])
        ORDER BY created_at, id
    """, (project_id,)).fetchall()
    discovered, connections, latest_audit = {}, {}, None
    for run in runs:
        observed = [(host["asset"], [("name", host["hostname"])]) for host in run["hosts"] or []]
        observed.extend((service["asset"], []) for service in run["services"] or [] if service["status"] == "complete")
        for address, identities in observed:
            if coverage.is_address(address):
                latest_audit = max(latest_audit or run["began_at"], run["began_at"])
                host = discovered.setdefault(address, {"address": address, "first_seen": run["captured_at"], "roles": []})
                host["first_seen"] = min(host["first_seen"], run["captured_at"])
                if identities:
                    host["identities"] = identities
        for outcome in run["outcomes"] or []:
            collector, target = outcome.get("collector"), outcome.get("asset")
            if (outcome.get("report") and collector and target and collector != target
                    and coverage.is_address(collector) and coverage.is_address(target)):
                transport = outcome["transport"]
                connections.setdefault((collector, target, transport),
                    {"collector": collector, "target": target, "transport": transport, "first_seen": run["captured_at"]})
    summaries = db.execute("""
        SELECT DISTINCT ON (task_id) coalesce(finished_at, created_at) AS captured_at, result->'node_states' AS states
        FROM server_operations WHERE project_id = %s AND kind = 'task' AND payload->>'mode' = 'inventory'
          AND status = 'completed' AND jsonb_typeof(result->'node_states') = 'object'
        ORDER BY task_id, created_at DESC, id DESC
    """, (project_id,)).fetchall()
    configured = [{"address": address, "roles": []} for run in summaries for address, state in run["states"].items()
                  if state in ("configured", "ready") and coverage.is_address(address)]
    checked = [report for address, report in latest.items() if coverage.is_address(address)]
    sources = [
        ("inventory-registry", registered, [feed["imported_at"] for feed in feeds]),
        ("audit-discovery", list(discovered.values()), [run["captured_at"] for run in runs]),
        ("network-summary", configured, [run["captured_at"] for run in summaries]),
        ("node-reports", [{"address": report["asset"], "roles": []} for report in checked],
         [report["created_at"] for report in checked]),
    ]
    reports = [{"source": source, "created_at": max(dates), "summary": {"hosts": hosts},
                "new_since": latest_audit if source == "audit-discovery" else max(dates)}
               for source, hosts, dates in sources if hosts]
    if connections:
        reports.append({"source": "audit-connection", "created_at": max(run["captured_at"] for run in runs),
                        "summary": {"edges": list(connections.values())}})
    return reports


def project_topology(db, project_id, latest=None):
    reports = project_observations(db, project_id, history=True)
    reports.extend(topology_inventory(db, project_id, coverage.latest_reports(db, project_id) if latest is None else latest))
    overrides = {row["address"]: row["role"] for row in db.execute("""
        SELECT host(address) AS address, role FROM network_device_roles WHERE project_id = %s
    """, (project_id,)).fetchall()}
    new_since = max((report.get("new_since", report["created_at"]) for report in reports
                     if report["source"] not in ("managed-inventory", "audit-connection")), default=None)
    graph = topology.build(reports, overrides, new_since=new_since)
    node_identity.enrich(db, project_id, graph["nodes"])
    return graph, reports


def topology_revision(db, project_id):
    changes = db.execute("""
        SELECT
            (SELECT max(finished_at) FROM server_operations WHERE project_id = %s AND status = 'completed') AS audit,
            (SELECT max(created_at) FROM network_observations WHERE project_id = %s) AS observation,
            (SELECT max(imported_at) FROM network_inventory_feeds WHERE project_id = %s) AS registry,
            (SELECT max(created_at) FROM oval_reports WHERE project_id = %s) AS oval,
            (SELECT max(created_at) FROM applicability_reports WHERE project_id = %s) AS applicability,
            (SELECT jsonb_object_agg(host(address), role) FROM network_device_roles WHERE project_id = %s) AS roles,
            (SELECT subnet_presets FROM projects WHERE id = %s) AS subnet_presets,
            (SELECT policy FROM segmentation_reports WHERE project_id = %s ORDER BY created_at DESC, id DESC LIMIT 1)
                AS segmentation_policy
    """, (project_id,) * 8).fetchone()
    roles = changes.pop("roles")
    subnets = changes.pop("subnet_presets")
    policy = changes.pop("segmentation_policy")
    timestamps = [value.isoformat() if value is not None else None for value in changes.values()]
    return sha256(canonical({"timestamps": timestamps, "roles": roles, "subnet_presets": subnets,
                             "segmentation_policy": policy}))


@app.get("/projects/{project_id}/network/topology/revision", include_in_schema=False)
def topology_status(request: Request, project_id: UUID):
    user = auth.session_user(request, touch=False)
    with connect() as db:
        auth.access(db, user, project_id)
        return {"revision": topology_revision(db, project_id)}


@app.get("/projects/{project_id}/network/topology")
def topology_view(request: Request, project_id: UUID, refresh: bool = False):
    user = auth.session_user(request, touch=not refresh)
    with connect() as db:
        access = auth.access(db, user, project_id)
        project = db.execute("SELECT id, name, training, subnet_presets FROM projects WHERE id = %s",
                             (project_id,)).fetchone()
        revision = topology_revision(db, project_id)
        latest = coverage.latest_reports(db, project_id)
        graph, reports = project_topology(db, project_id, latest)
        policy = db.execute("""
            SELECT policy FROM segmentation_reports WHERE project_id = %s
            ORDER BY created_at DESC, id DESC LIMIT 1
        """, (project_id,)).fetchone()
    by_address = {node["address"]: node for node in graph["nodes"]}
    connections = {address: [] for address in by_address}
    for edge in graph["edges"]:
        connections[edge["a"]].append(by_address[edge["b"]])
        connections[edge["b"]].append(by_address[edge["a"]])
    declared = list(project["subnet_presets"])
    if policy:
        declared.extend(rule[key] for rule in policy["policy"].get("rules", []) for key in ("src", "dst"))
    request.state.page_scripts = True
    return context(request, "topology.html", project_id=project_id, project=project, user=user,
                   can_write=not project["training"] and access in auth.WRITERS, graph=graph,
                   map_layout=topology.layout_zones(graph, declared), reports=reports, latest=latest, revision=revision,
                   connections=connections, source_labels=NETWORK_SOURCES, device_labels=DEVICE_LABELS)


def latest_network_baseline(db, project_id):
    return db.execute("""
        SELECT b.id, b.sha256, b.inventory, b.created_at, u.username
        FROM network_baselines AS b JOIN users u ON u.id = b.submitted_by
        WHERE b.project_id = %s ORDER BY b.created_at DESC, b.id DESC LIMIT 1
    """, (project_id,)).fetchone()


@app.get("/projects/{project_id}/network/monitor")
def network_monitor_view(request: Request, project_id: UUID, user: User,
                         status: Literal["changed", "new", "missing", "known", "unreviewed"] | None = None,
                         page: Annotated[int, Query(ge=1)] = 1):
    with connect() as db:
        role = auth.access(db, user, project_id)
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
        baseline = latest_network_baseline(db, project_id)
        inventory = network_monitor.inventory(project_observations(db, project_id))
        segmentation_report = db.execute("""
            SELECT id, policy, results, created_at FROM segmentation_reports
            WHERE project_id = %s ORDER BY created_at DESC, id LIMIT 1
        """, (project_id,)).fetchone()
    rows, counts = network_monitor.compare(baseline["inventory"] if baseline else None, inventory)
    if status:
        rows = [row for row in rows if row["status"] == status]
    pages = max(1, (len(rows) + 49) // 50)
    if page > pages:
        raise HTTPException(404, "Страница контроля узлов не найдена.")
    return context(request, "network_monitor.html", project_id=project_id, user=user, baseline=baseline,
                   fingerprint=sha256(canonical(inventory)) if inventory else None,
                   can_approve=not training and role == "administrator", inventory_size=len(inventory),
                   rows=rows[(page - 1) * 50:page * 50], counts=counts, status=status, page_number=page, pages=pages,
                   statuses=network_monitor.STATUSES, identifiers=network_monitor.IDENTIFIERS,
                   source_labels=NETWORK_SOURCES, device_labels=DEVICE_LABELS,
                   segmentation_report=segmentation_report, violations=network_monitor.violations(segmentation_report))


@app.post("/projects/{project_id}/network/monitor/baseline")
def approve_network_baseline(project_id: UUID, user: User, csrf: Annotated[str, Form()],
                             fingerprint: Annotated[str, Form(pattern=r"^[0-9a-f]{64}$")]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        project = db.execute("SELECT training FROM projects WHERE id = %s FOR UPDATE", (project_id,)).fetchone()
        if project["training"]:
            raise HTTPException(422, "Выберите рабочий проект.")
        inventory = network_monitor.inventory(project_observations(db, project_id))
        if not inventory:
            raise HTTPException(422, "Сначала импортируйте сетевые наблюдения.")
        if sha256(canonical(inventory)) != fingerprint:
            raise HTTPException(409, "Наблюдения изменились. Обновите страницу и проверьте новый список.")
        previous = latest_network_baseline(db, project_id)
        if not previous or previous["sha256"] != fingerprint:
            baseline = db.execute("""
                INSERT INTO network_baselines(project_id, submitted_by, sha256, inventory)
                VALUES (%s, %s, %s, %s) RETURNING id
            """, (project_id, user["id"], fingerprint, Jsonb(inventory))).fetchone()
            db.execute("""
                INSERT INTO audit_events(project_id, user_id, event, object_id)
                VALUES (%s, %s, 'network_baseline_approved', %s)
            """, (project_id, user["id"], baseline["id"]))
    return RedirectResponse(f"/projects/{project_id}/network/monitor", 303)


def coverage_page(request, project_id, user, scope=None, status="", page=1, message=None, http_status=200,
                  open_panel=""):
    with connect() as db:
        role = auth.access(db, user, project_id)
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
        settings = db.execute("SELECT * FROM network_coverage_settings WHERE project_id = %s", (project_id,)).fetchone()
        settings = settings or coverage.DEFAULTS
        feeds = db.execute("""
            SELECT id, kind, label, sha256, hosts, skipped, imported_at FROM network_inventory_feeds
            WHERE project_id = %s ORDER BY kind, label
        """, (project_id,)).fetchall()
        attempts = db.execute("""
            SELECT source_key, asset, source_name, status, message, attempted_at FROM node_read_outcomes
            WHERE project_id = %s ORDER BY attempted_at DESC, source_key
        """, (project_id,)).fetchall()
        observed = coverage.latest_observations(db, project_id)
        reports = coverage.latest_reports(db, project_id)
    effective = {**settings, "scope": settings["scope"] if scope is None else scope.strip()}
    try:
        bounds = node_sources.range_bounds(effective["scope"]) if effective["scope"] else None
    except node_sources.SourceError as exc:
        message, http_status = str(exc), exc.status
        open_panel = "filters"
        effective["scope"] = settings["scope"]
        bounds = node_sources.range_bounds(settings["scope"]) if settings["scope"] else None
    sources, warnings = [], []
    if not training:
        try:
            sources, warnings = node_sources.discover_for(project_id)
        except node_sources.SourceError as exc:
            warnings.append(str(exc))
    rows, counts, range_size = coverage.evaluate(effective, observed, feeds, sources, attempts, reports,
                                                now=datetime.now(timezone.utc))
    known = len(rows)
    if status:
        rows = [row for row in rows if row["status"] == status]
    pages = max(1, (len(rows) + 49) // 50)
    if page > pages:
        raise HTTPException(404, "Страница покрытия не найдена.")
    paging = urlencode({**({"scope": scope} if scope is not None else {}), **({"status": status} if status else {})})
    read_query = urlencode({"scope": effective["scope"]}) if effective["scope"] else ""
    response = context(request, "network_coverage.html", project_id=project_id, user=user, settings=settings,
                       effective=effective, scope_input=scope if scope is not None else settings["scope"], bounds=bounds,
                       range_size=range_size, known=known, rows=rows[(page - 1) * 50:page * 50], counts=counts,
                       statuses=coverage.STATUSES, status=status, pages=pages, page_number=page, paging=paging,
                       read_query=read_query, can_configure=not training and role == "administrator",
                       can_import=not training and role in auth.WRITERS, feeds=feeds, kinds=coverage.KINDS,
                       warnings=warnings, message=message, form_error=http_status >= 400, open_panel=open_panel,
                       source_labels=NETWORK_SOURCES)
    response.status_code = http_status
    return response


@app.get("/projects/{project_id}/network/coverage")
def network_coverage_view(request: Request, project_id: UUID, user: User,
                          scope: Annotated[str | None, Query(max_length=128)] = None,
                          status: Annotated[str, Query(pattern="^(?:" + "|".join(coverage.STATUSES) + "|)$")] = "",
                          saved: Literal["settings", "inventory", "removed"] | None = None,
                          page: Annotated[int, Query(ge=1)] = 1):
    messages = {"settings": "Настройки проекта сохранены.", "inventory": "Инвентарь обработан.",
                "removed": "Источник удалён из инвентаря."}
    return coverage_page(request, project_id, user, scope, status, page, messages.get(saved))


@app.post("/projects/{project_id}/network/coverage/settings")
def network_coverage_settings(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                              observation_hours: Annotated[int, Form(ge=1, le=8760)],
                              inventory_hours: Annotated[int, Form(ge=1, le=8760)],
                              audit_hours: Annotated[int, Form(ge=1, le=8760)],
                              scope: Annotated[str, Form(max_length=128)] = "", signed_only: Annotated[bool, Form()] = False):
    auth.csrf_check(user, csrf)
    scope = scope.strip()
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        project = db.execute("SELECT training FROM projects WHERE id = %s FOR UPDATE", (project_id,)).fetchone()
        if project["training"]:
            raise HTTPException(422, "Выберите рабочий проект.")
        if scope:
            try:
                node_sources.range_bounds(scope)
            except node_sources.SourceError as exc:
                return coverage_page(request, project_id, user, message=str(exc), http_status=exc.status,
                                     open_panel="settings")
        db.execute("""
            INSERT INTO network_coverage_settings(project_id, scope, observation_hours, inventory_hours, audit_hours, signed_only)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (project_id) DO UPDATE SET scope = EXCLUDED.scope, observation_hours = EXCLUDED.observation_hours,
                inventory_hours = EXCLUDED.inventory_hours, audit_hours = EXCLUDED.audit_hours, signed_only = EXCLUDED.signed_only,
                updated_at = now()
        """, (project_id, scope, observation_hours, inventory_hours, audit_hours, signed_only))
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event) VALUES (%s, %s, 'network_coverage_settings_changed')
        """, (project_id, user["id"]))
    return RedirectResponse(f"/projects/{project_id}/network/coverage?saved=settings#settings", 303)


@app.post("/projects/{project_id}/network/coverage/inventory")
def network_coverage_inventory(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                               kind: Annotated[coverage.InventoryKind, Form()],
                               name: Annotated[str, Form(min_length=1, max_length=80)],
                               inventory: BinaryUpload):
    auth.csrf_check(user, csrf)
    label = " ".join(name.split())
    try:
        with connect() as db:
            auth.access(db, user, project_id, auth.WRITERS)
            project = db.execute("SELECT training FROM projects WHERE id = %s FOR UPDATE", (project_id,)).fetchone()
            if project["training"]:
                raise HTTPException(422, "Выберите рабочий проект.")
            if not label or any(ord(char) < 32 for char in label):
                raise CatalogError("Укажите название источника.")
            data = inventory.file.read(coverage.INVENTORY_LIMIT + 1)
            coverage.save_inventory(db, project_id, user["id"], kind, label, data)
    except CatalogError as exc:
        return coverage_page(request, project_id, user, message=str(exc), http_status=422,
                             open_panel="inventory")
    return RedirectResponse(f"/projects/{project_id}/network/coverage?saved=inventory#inventory", 303)


@app.post("/projects/{project_id}/network/coverage/inventory/{feed_id}/remove")
def remove_network_coverage_inventory(project_id: UUID, feed_id: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, ("administrator",))
        removed = db.execute("DELETE FROM network_inventory_feeds WHERE project_id = %s AND id = %s RETURNING id",
                             (project_id, feed_id)).fetchone()
        if not removed:
            raise HTTPException(404, "Источник инвентаря не найден.")
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES (%s, %s, 'network_inventory_removed', %s)
        """, (project_id, user["id"], feed_id))
    return RedirectResponse(f"/projects/{project_id}/network/coverage?saved=removed#inventory", 303)


@app.post("/projects/{project_id}/network/topology/role")
def assign_device_role(project_id: UUID, user: User, csrf: Annotated[str, Form()],
                       address: Annotated[str, Form(max_length=64)], role: Annotated[ManualRole, Form()]):
    auth.csrf_check(user, csrf)
    try:
        address = network.observation_address(address).compressed
    except network.ReportError as exc:
        raise HTTPException(422, str(exc)) from exc
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        if db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]:
            raise HTTPException(422, "Для назначения типа выберите рабочий проект.")
        if role == "auto":
            row = db.execute("""
                DELETE FROM network_device_roles WHERE project_id = %s AND address = %s::inet RETURNING id
            """, (project_id, address)).fetchone()
        else:
            row = db.execute("""
                INSERT INTO network_device_roles(project_id, address, role, submitter) VALUES (%s, %s::inet, %s, %s)
                ON CONFLICT (project_id, address) DO UPDATE SET
                    role = EXCLUDED.role, submitter = EXCLUDED.submitter, updated_at = now()
                RETURNING id
            """, (project_id, address, role, user["id"])).fetchone()
        if row:
            db.execute("""
                INSERT INTO audit_events(project_id, user_id, event, object_id)
                VALUES (%s, %s, 'network_device_role_changed', %s)
            """, (project_id, user["id"], row["id"]))
    return RedirectResponse(f"/projects/{project_id}/network/topology", 303)


def require_network_write(db, project_id, user):
    role = auth.access(db, user, project_id, auth.WRITERS)
    training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
    if training:
        raise HTTPException(422, "Для импорта выберите рабочий проект.")
    return role


def save_network_observation(db, project_id, user, source, report):
    require_network_write(db, project_id, user)
    data = report.file.read(network.MAX_REPORT + 1)
    summary = network.parse_report(source, data)
    return store_network_observation(db, project_id, user, source, summary, sha256(data))


def store_network_observation(db, project_id, user, source, summary, digest):
    row = db.execute("""
        INSERT INTO network_observations(project_id, submitter, source, sha256, summary)
        VALUES (%s, %s, %s, %s, %s)
        ON CONFLICT (project_id, source, sha256) DO UPDATE SET summary = EXCLUDED.summary
        WHERE network_observations.summary IS DISTINCT FROM EXCLUDED.summary RETURNING id
    """, (project_id, user["id"], source, digest, Jsonb(summary))).fetchone()
    if row:
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES (%s, %s, 'network_report_imported', %s)
        """, (project_id, user["id"], row["id"]))
        return row["id"]
    return db.execute("""
        SELECT id FROM network_observations WHERE project_id = %s AND source = %s AND sha256 = %s
    """, (project_id, source, digest)).fetchone()["id"]


@app.post("/projects/{project_id}/network")
def upload_network_report(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                          source: Annotated[NetworkSource, Form()], report: BinaryUpload):
    auth.csrf_check(user, csrf)
    try:
        with connect() as db:
            save_network_observation(db, project_id, user, source, report)
    except network.ReportError as exc:
        response = network_page(request, project_id, user, message=str(exc))
        response.status_code = 422
        return response
    return RedirectResponse(f"/projects/{project_id}/network", 303)


def network_analysis_page(request, project_id, user, tool, report_id=None, q="", port=None,
                          min_packets=None, message=None, source=None, nmap_command="", nmap_output=None):
    sources = ANALYSIS_SOURCES[tool]
    with connect() as db:
        role = auth.access(db, user, project_id)
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
        history = db.execute("""
            SELECT id, source, sha256, created_at FROM network_observations
            WHERE project_id = %s AND source = ANY(%s) ORDER BY created_at DESC, id DESC LIMIT 20
        """, (project_id, list(sources))).fetchall()
        selected = None
        if report_id or history:
            selected = db.execute("""
                SELECT id, source, sha256, created_at, summary FROM network_observations
                WHERE project_id = %s AND source = ANY(%s) AND id = %s
            """, (project_id, list(sources), report_id or history[0]["id"])).fetchone()
            if report_id and selected is None:
                raise HTTPException(404, "Отчёт инструмента не найден в этом проекте.")
    needle = q.strip().casefold()
    hosts, edges = [], []
    summary = selected["summary"] if selected else {}
    if tool == "nmap":
        for host in summary.get("hosts", []):
            names = [value for kind, value in host.get("identities", []) if kind == "name"]
            ports = [item for item in host["ports"] if port is None or item["number"] == port]
            if port is not None and not ports:
                continue
            services = [item.get("service") or "" for item in ports]
            if any(needle in value.casefold() for value in [*host["addresses"], *names, *services]):
                hosts.append({"addresses": host["addresses"], "names": names, "ports": ports})
    else:
        edges = sorted((edge for edge in summary.get("edges", [])
                        if edge["packets"] >= (min_packets or 0) and (needle in edge["a"] or needle in edge["b"])),
                       key=lambda edge: (-edge["packets"], edge["a"], edge["b"]))
    can_write = not training and role in auth.WRITERS
    show_capture = can_write and tool == "wireshark"
    capture_config = packet_capture.configuration() if show_capture else None
    capture = packet_capture.status(project_id) if show_capture else None
    return context(request, "network_analysis.html", project_id=project_id, user=user,
                   can_write=can_write, tool=tool, sources=sources,
                   source_labels=NETWORK_SOURCES, history=history, selected=selected, summary=summary,
                   q=q, port=port, min_packets=min_packets, hosts=hosts, edges=edges, message=message,
                   source=source, report_limit=network.MAX_REPORT // 1024, capture_config=capture_config,
                   capture=capture, can_stop_capture=capture and (role == "administrator" or capture["owner"] == user["id"]),
                   nmap_examples=nmap_diagnostics.EXAMPLES, nmap_command=nmap_command, nmap_output=nmap_output)


@app.get("/projects/{project_id}/network/analysis", include_in_schema=False)
def network_analysis(request: Request, project_id: UUID, user: User, tool: AnalysisTool = "nmap",
                     report_id: UUID | None = None, q: Annotated[str, Query(max_length=160)] = "",
                     port: Annotated[AnalysisPort, Query()] = None,
                     min_packets: Annotated[AnalysisPacketCount, Query()] = None):
    return network_analysis_page(request, project_id, user, tool, report_id, q, port, min_packets)


@app.post("/projects/{project_id}/network/analysis", include_in_schema=False)
def upload_analysis_report(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                           source: Annotated[AnalysisSource, Form()], report: BinaryUpload):
    auth.csrf_check(user, csrf)
    tool = "nmap" if source == "nmap" else "wireshark"
    try:
        with connect() as db:
            report_id = save_network_observation(db, project_id, user, source, report)
    except network.ReportError as exc:
        response = network_analysis_page(request, project_id, user, tool, message=str(exc), source=source)
        response.status_code = 422
        return response
    return RedirectResponse(f"/projects/{project_id}/network/analysis?tool={tool}&report_id={report_id}", 303)


@app.post("/projects/{project_id}/network/analysis/capture", include_in_schema=False)
def start_network_capture(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        require_network_write(db, project_id, user)
    try:
        packet_capture.start(project_id, user["id"])
    except network.ReportError as exc:
        response = network_analysis_page(request, project_id, user, "wireshark", message=str(exc))
        response.status_code = 422
        return response
    return RedirectResponse(f"/projects/{project_id}/network/analysis?tool=wireshark", 303)


@app.post("/projects/{project_id}/network/analysis/capture/{capture_id}/stop", include_in_schema=False)
def stop_network_capture(request: Request, project_id: UUID, capture_id: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        role = require_network_write(db, project_id, user)
    try:
        with packet_capture.finish(project_id, capture_id, user["id"], administrator=role == "administrator") as result:
            summary, digest = result
            with connect() as db:
                require_network_write(db, project_id, user)
                report_id = store_network_observation(db, project_id, user, "wireshark", summary, digest)
    except network.ReportError as exc:
        response = network_analysis_page(request, project_id, user, "wireshark", message=str(exc))
        response.status_code = 422
        return response
    return RedirectResponse(f"/projects/{project_id}/network/analysis?tool=wireshark&report_id={report_id}", 303)


@app.post("/projects/{project_id}/network/analysis/nmap", include_in_schema=False)
def run_nmap_diagnostic(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                        command: Annotated[str, Form(min_length=1, max_length=120)]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        require_network_write(db, project_id, user)
    try:
        output = nmap_diagnostics.run(command)
    except network.ReportError as exc:
        response = network_analysis_page(request, project_id, user, "nmap", message=str(exc), nmap_command=command)
        response.status_code = 422
        return response
    return network_analysis_page(request, project_id, user, "nmap", nmap_command=command, nmap_output=output)


def segmentation_page(request, project_id, user, report_id=None, demo=False, message=None):
    with connect() as db:
        role = auth.access(db, user, project_id)
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
        observations = db.execute("""
            SELECT id, sha256, created_at, summary ? 'tcp_evidence' AS has_evidence
            FROM network_observations WHERE project_id = %s AND source = 'zeek-conn'
            ORDER BY created_at DESC, id LIMIT 20
        """, (project_id,)).fetchall()
        reports = db.execute("""
            SELECT id, policy->>'name' AS name, created_at
            FROM segmentation_reports WHERE project_id = %s ORDER BY created_at DESC, id LIMIT 20
        """, (project_id,)).fetchall()
        selected = None
        if report_id is not None:
            selected = db.execute("""
                SELECT r.policy, r.policy_sha256, r.evaluator_version, r.results,
                       n.sha256 AS log_sha256, n.created_at AS imported_at
                FROM segmentation_reports AS r
                JOIN network_observations AS n ON (n.id, n.project_id) = (r.observation_id, r.project_id)
                WHERE r.project_id = %s AND r.id = %s
            """, (project_id, report_id)).fetchone()
            if selected is None:
                raise HTTPException(404, "Отчёт не найден")
    if demo and selected is None:
        policy = segmentation.example_policy()
        evidence = network.parse_report("zeek-conn", segmentation.EXAMPLE_LOG)["tcp_evidence"]
        selected = {"policy": policy.model_dump(mode="json"), "results": segmentation.evaluate(policy, evidence),
                    "demo": True}
    return context(request, "segmentation.html", project_id=project_id, user=user, reports=reports,
                   can_write=not training and role in auth.WRITERS, observations=observations,
                   selected=selected, message=message)


@app.get("/projects/{project_id}/network/segmentation")
def segmentation_view(request: Request, project_id: UUID, user: User, report_id: UUID | None = None,
                      demo: bool = False):
    return segmentation_page(request, project_id, user, report_id, demo)


@app.get("/projects/{project_id}/network/segmentation/sample/{kind}")
def segmentation_sample(project_id: UUID, user: User, kind: Literal["policy", "log"]):
    with connect() as db:
        auth.access(db, user, project_id)
    if kind == "policy":
        return JSONResponse(segmentation.example_policy().model_dump(mode="json"),
                            headers={"Content-Disposition": 'attachment; filename="segmentation-example.json"'})
    return Response(segmentation.EXAMPLE_LOG, media_type="application/x-ndjson",
                    headers={"Content-Disposition": 'attachment; filename="conn-example.log"'})


@app.post("/projects/{project_id}/network/segmentation")
def assess_segmentation(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                        observation_id: Annotated[UUID, Form()], report: BinaryUpload):
    auth.csrf_check(user, csrf)
    try:
        with connect() as db:
            auth.access(db, user, project_id, auth.WRITERS)
            if db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]:
                raise HTTPException(422, "Для проверки политики выберите рабочий проект.")
            log = db.execute("""
                SELECT summary->'tcp_evidence' AS evidence FROM network_observations
                WHERE project_id = %s AND id = %s AND source = 'zeek-conn'
            """, (project_id, observation_id)).fetchone()
            if log is None:
                raise HTTPException(404, "Журнал Zeek не найден в проекте.")
            data = report.file.read(segmentation.MAX_POLICY + 1)
            policy = segmentation.parse(data)
            evidence = log["evidence"]
            policy_sha, evidence_sha = sha256(data), sha256(canonical(evidence))
            key = (project_id, observation_id, policy_sha, evidence_sha, segmentation.VERSION)
            saved = db.execute("""
                INSERT INTO segmentation_reports(project_id, observation_id, policy_sha256, evidence_sha256,
                                                 evaluator_version, submitter, policy, results)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (project_id, observation_id, policy_sha256, evidence_sha256, evaluator_version)
                DO NOTHING RETURNING id
            """, (*key, user["id"], Jsonb(policy.model_dump(mode="json")),
                  Jsonb(segmentation.evaluate(policy, evidence)))).fetchone()
            if saved:
                db.execute("""
                    INSERT INTO audit_events(project_id, user_id, event, object_id)
                    VALUES (%s, %s, 'segmentation_report_created', %s)
                """, (project_id, user["id"], saved["id"]))
            else:
                saved = db.execute("""
                    SELECT id FROM segmentation_reports WHERE project_id = %s AND observation_id = %s
                    AND policy_sha256 = %s AND evidence_sha256 = %s AND evaluator_version = %s
                """, key).fetchone()
    except (CatalogError, ValidationError) as exc:
        if isinstance(exc, ValidationError):
            failure = exc.errors(include_input=False, include_context=False, include_url=False)[0]
            field = ".".join(str(part) for part in failure["loc"])
            message = ("Поле " + field + ". " if field else "") + failure["msg"].removeprefix("Value error, ")
        else:
            message = str(exc)
        response = segmentation_page(request, project_id, user, message=message)
        response.status_code = 422
        return response
    return RedirectResponse(f"/projects/{project_id}/network/segmentation?report_id={saved['id']}", 303)


def get_node_report(db, project_id, report_id):
    selected = db.execute("""
        SELECT id, asset, platform, source_key, source_name, input_sha256, created_at, report, collector_evidence
        FROM oval_reports WHERE project_id = %s AND id = %s
    """, (project_id, report_id)).fetchone()
    if selected is None:
        raise HTTPException(404, "Отчёт OVAL не найден.")
    return selected


def node_reports_page(request, project_id, user, asset="", scope="", report_id=None, page=1,
                      message=None, batch=None, coverage_preview=None, status_code=200):
    with connect() as db:
        role = auth.access(db, user, project_id)
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
        reports = db.execute("""
            SELECT id, asset, platform, source_name, created_at
            FROM oval_reports WHERE project_id = %s AND (%s = '' OR asset = %s)
            ORDER BY created_at DESC, id LIMIT 20
        """, (project_id, asset, asset)).fetchall()
        managed_reports = db.execute(sql.SQL("""
            WITH current_snapshots AS ({})
            SELECT id, host(asset) AS address, hostname, platform, captured_at, facts_captured_at, facts_submicro_ns
            FROM current_snapshots s
            WHERE %(asset)s = '' OR host(asset) = %(asset)s OR lower(hostname) = lower(%(asset)s)
            ORDER BY {} LIMIT 20
        """).format(managed_inventory.CURRENT_SNAPSHOTS, sql.SQL(managed_inventory.CURRENT_RECENT_ORDER)),
            {"project": project_id, "asset": asset}).fetchall()
        managed_reports = managed_inventory.snapshot_list_rows(managed_reports)
        selected = get_node_report(db, project_id, report_id) if report_id is not None else None
        baselines = db.execute("""
            SELECT id, source_name, created_at
            FROM oval_reports WHERE project_id = %s AND asset = %s AND platform = %s AND id <> %s
            ORDER BY created_at DESC, id LIMIT 100
        """, (project_id, selected["asset"], selected["platform"], selected["id"])).fetchall() if selected else []
    can_write = not training and role in auth.WRITERS
    sources = []
    source_warnings = []
    if can_write:
        try:
            sources, source_warnings = node_sources.discover_for(project_id)
            if asset:
                sources = [source for source in sources if source.asset == asset]
            if scope:
                sources = node_sources.select_range(sources, scope)
        except node_sources.SourceError as exc:
            sources = []
            if message is None:
                message, status_code = str(exc), exc.status
    rows, pages, targeted_groups = [], 0, []
    if selected:
        rows = selected["report"]["results"]
        pages = (len(rows) + 49) // 50
        if page > max(1, pages):
            raise HTTPException(404, "Страница отчёта не найдена.")
        rows = rows[(page - 1) * 50:page * 50]
        evaluation = selected["report"].get("evaluation", {})
        if (can_write and role == "administrator" and selected["platform"] == "windows" and
                evaluation.get("mode") in ("windows-recorded", "altex-recorded") and
                selected["source_key"].startswith("source:") and
                any(row["result"] in oval_windows_facts.PENDING for row in rows)):
            try:
                targeted_groups = oval_windows_facts.groups_for_target(project_id, selected["asset"])
            except CatalogError:
                targeted_groups = []
    response = context(request, "node_reports.html", project_id=project_id, user=user, asset=asset, scope=scope,
                       can_write=can_write, sources=sources, source_warnings=source_warnings,
                       reports=reports, managed_reports=managed_reports, rows=rows, pages=pages,
                       page_number=page, selected=selected, baselines=baselines, message=message, batch=batch,
                       coverage_preview=coverage_preview, targeted_groups=targeted_groups,
                       result_labels=oval.RESULT_LABELS, evaluation_reasons=oval.EVALUATION_REASONS)
    response.status_code = status_code
    return response


@app.get("/projects/{project_id}/network/node-reports")
def node_reports_view(request: Request, project_id: UUID, user: User,
                      asset: Annotated[str, Query(max_length=160)] = "",
                      scope: Annotated[str, Query(max_length=128)] = "", report_id: UUID | None = None,
                      page: Annotated[int, Query(ge=1)] = 1):
    return node_reports_page(request, project_id, user, applicability.normalize_asset(asset), scope.strip(),
                             report_id, page)


@app.get("/projects/{project_id}/network/node-reports/compare")
def compare_node_reports(request: Request, project_id: UUID, user: User, report_id: UUID, baseline_id: UUID,
                         page: Annotated[int, Query(ge=1)] = 1,
                         status: Literal["introduced", "persistent", "resolved", "inconclusive", "clear",
                                         "not_applicable"] | None = None):
    with connect() as db:
        auth.access(db, user, project_id)
        current = get_node_report(db, project_id, report_id)
        baseline = get_node_report(db, project_id, baseline_id)
    if report_id == baseline_id:
        raise HTTPException(422, "Выберите два разных отчёта.")
    if (current["asset"], current["platform"]) != (baseline["asset"], baseline["platform"]):
        raise HTTPException(422, "Выберите отчёты одного узла и платформы.")
    before_host = baseline["report"].get("host", "").casefold().rstrip(".")
    after_host = current["report"].get("host", "").casefold().rstrip(".")
    if before_host and after_host and before_host != after_host:
        raise HTTPException(422, "В отчётах указаны разные имена компьютеров.")
    rows, counts = oval_compare.compare(baseline["report"], current["report"])
    if status:
        rows = [row for row in rows if row["status"] == status]
    pages = max(1, (len(rows) + 49) // 50)
    if page > pages:
        raise HTTPException(404, "Страница сравнения не найдена.")
    return context(request, "node_reports_compare.html", project_id=project_id, user=user, current=current,
                   baseline=baseline, rows=rows[(page - 1) * 50:page * 50], counts=counts, status=status,
                   page_number=page, pages=pages, statuses=oval_compare.LABELS, reasons=oval_compare.REASONS,
                   result_labels=oval.RESULT_LABELS)


@app.get("/projects/{project_id}/network/node-reports/{report_id}/export")
def export_node_report(request: Request, project_id: UUID, report_id: UUID, user: User,
                       output_format: Annotated[Literal["pdf", "xml", "html"], Query(alias="format")] = "pdf",
                       encrypted: bool = False):
    with connect() as db:
        auth.access(db, user, project_id)
        saved = get_node_report(db, project_id, report_id)

    report = oval_export.report_context(saved)
    if output_format == "html":
        data = templates.get_template("node_report_export.html").render(**report)
    elif output_format == "xml":
        data = oval_export.render_xml(report)
    else:
        try:
            data = oval_export.render_pdf(report)
        except FileNotFoundError as exc:
            raise HTTPException(503, "Для PDF на сервере требуется Arial или DejaVu Sans.") from exc
    return protected_files.download_report(request, data, oval_export.MEDIA_TYPES[output_format],
                                           f"auditledger-oval-{report_id}.{output_format}", encrypted=encrypted)


def save_oval_report(db, project_id, submitter, asset, platform, source_key, source_name, data, report, evidence=None):
    key = (project_id, asset, platform, source_key, sha256(data))
    row = db.execute("""
        INSERT INTO oval_reports(project_id, asset, platform, source_key, input_sha256, source_name, submitter, report,
                                 collector_evidence)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (project_id, asset, platform, source_key, input_sha256) DO NOTHING RETURNING id
    """, (*key, source_name, submitter, Jsonb(report), Jsonb(evidence) if evidence else None)).fetchone()
    if row:
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES (%s, %s, 'oval_report_imported', %s)
        """, (project_id, submitter, row["id"]))
        return row["id"]
    existing = db.execute("""
        SELECT id FROM oval_reports WHERE project_id = %s AND asset = %s AND platform = %s
        AND source_key = %s AND input_sha256 = %s
    """, key).fetchone()["id"]
    if evidence:
        db.execute("UPDATE oval_reports SET collector_evidence = %s WHERE id = %s AND collector_evidence IS NULL",
                   (Jsonb(evidence), existing))
    return existing


def node_report_access(db, user, project_id):
    auth.access(db, user, project_id, auth.WRITERS)
    if db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]:
        raise HTTPException(422, "Для чтения отчёта выберите рабочий проект.")


@app.post("/projects/{project_id}/network/node-reports")
def upload_oval_report(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                       asset: Annotated[applicability.Text, Form()], platform: Annotated[Literal["windows", "linux"], Form()],
                       report: BinaryUpload):
    auth.csrf_check(user, csrf)
    try:
        with connect() as db:
            node_report_access(db, user, project_id)
            data = report.file.read(oval.MAX_UPLOAD + 1)
            if len(data) > oval.MAX_UPLOAD:
                raise CatalogError("Файл превышает 240 КиБ. Для больших отчётов используйте настроенный источник.")
            normalized = oval.parse(data)
            oval.validate_node(normalized, platform, asset=asset)
            saved = save_oval_report(db, project_id, user["id"], applicability.normalize_asset(asset), platform,
                                    "upload", "Загрузка XML", data, normalized)
    except CatalogError as exc:
        return node_reports_page(request, project_id, user, message=str(exc), status_code=422)
    return RedirectResponse(f"/projects/{project_id}/network/node-reports?report_id={saved}", 303)


read_verified_node_export = node_sources.read_verified_export


@app.get("/projects/{project_id}/network/snapshot-folder", include_in_schema=False)
def snapshot_folder_history(request: Request, project_id: UUID, user: User, run: UUID | None = None):
    from . import server_jobs

    with connect() as db:
        auth.access(db, user, project_id)
        history = db.execute("""
            SELECT id, payload, result, error, status, created_at,
                CASE WHEN status IN ('running', 'failed') AND result ? 'stages' THEN (
                    SELECT jsonb_agg(r.outcome ORDER BY r.received_at, r.source_key)
                    FROM project_task_receipts r WHERE r.operation_id = o.id
                ) END AS receipts
            FROM server_operations o
            WHERE project_id = %s AND kind = 'snapshot-folder'
            ORDER BY (id = %s) DESC NULLS LAST, created_at DESC, id DESC LIMIT 10
        """, (project_id, run)).fetchall()
    # Квитанции фиксируются вместе с каждым сохранённым отчётом, поэтому прерванный запуск всё равно покажет выполненную работу.
    for operation in history:
        if receipts := operation.pop("receipts"):
            result = operation["result"]
            result["outcomes"] = receipts
            result["stages"] = server_jobs.pipeline_stages(receipts, result["stages"]["expected"])
    return context(request, "snapshot_folder.html", project_id=project_id, user=user, history=history)


@app.post("/projects/{project_id}/network/node-reports/{report_id}/targeted", include_in_schema=False)
def targeted_node_report(request: Request, project_id: UUID, report_id: UUID, user: User,
                         csrf: Annotated[str, Form()],
                         group_id: Annotated[str, Form(pattern=node_sources.SOURCE_ID_PATTERN)],
                         definition_id: Annotated[str, Form(pattern=oval.DEFINITION_ID.pattern, max_length=150)]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        node_report_access(db, user, project_id)
        auth.access(db, user, project_id, ("administrator",))
        selected = get_node_report(db, project_id, report_id)
    try:
        evaluation = selected["report"].get("evaluation", {})
        if (selected["platform"] != "windows" or evaluation.get("mode") not in ("windows-recorded", "altex-recorded")
                or not selected["source_key"].startswith("source:") or not any(
                    row["id"] == definition_id and row["result"] in oval_windows_facts.PENDING
                    for row in selected["report"]["results"])):
            raise CatalogError("Выберите неопределённый результат из отчёта Windows по сохранённым характеристикам.")
        group = next((entry for entry in oval_windows_facts.groups_for_target(project_id, selected["asset"])
                      if entry.id == group_id), None)
        if group is None:
            raise CatalogError("Для адреса узла требуется разрешённая группа инвентаризации Windows.")
        sources, _ = node_sources.discover_for(project_id)
        source = next((entry for entry in sources if "source:" + entry.id == selected["source_key"] and
                       entry.asset == selected["asset"] and entry.format == "oval-syschar" and entry.platform == "windows"), None)
        if source is None or not source.definitions:
            raise CatalogError("Исходные характеристики или их определения OVAL недоступны.")
        facts, evidence = read_verified_node_export(source, oval.MAX_RESULTS_FILE)
        rules, verification = node_sources.read_definitions(source.definitions, oval.MAX_DEFINITIONS_FILE,
                                                            platform="windows")
        if (sha256(facts) != evaluation.get("facts_sha256") or sha256(rules) != evaluation.get("definitions_sha256")):
            raise CatalogError("Снимок или редакция OVAL изменились. Импортируйте текущие характеристики узла.")

        def collect(identity, plan):
            with connect() as db:
                node_report_access(db, user, project_id)
                auth.access(db, user, project_id, ("administrator",))
            current = managed_inventory.groups_for(project_id).get(group_id)
            if current is None or managed_inventory.group_fingerprint(current) != managed_inventory.group_fingerprint(group):
                raise CatalogError("Настройки группы изменились. Повторите точечную проверку.")
            return oval_windows_facts.reader(current, source.asset)(identity, plan)

        data, report = oval_windows_facts.evaluate_targeted(facts, rules, [definition_id], collect)
        oval.validate_node(report, source.platform, source.expected_hostname, source.asset)
        report["evaluation"]["targeted"]["origin_report_id"] = str(selected["id"])
        if verification is not None:
            report["evaluation"]["signature"] = verification
        with connect() as db:
            node_report_access(db, user, project_id)
            auth.access(db, user, project_id, ("administrator",))
            saved = save_oval_report(db, project_id, user["id"], source.asset, "windows", "targeted:" + source.id,
                                    source.name + " · точечная оценка", data, report, evidence)
    except (node_sources.SourceError, CatalogError) as exc:
        return node_reports_page(request, project_id, user, asset=selected["asset"], report_id=selected["id"],
                                 message=str(exc), status_code=getattr(exc, "status", 422))
    return RedirectResponse(f"/projects/{project_id}/network/node-reports?report_id={saved}", 303)


@app.post("/projects/{project_id}/network/node-reports/coverage", include_in_schema=False)
def preview_node_coverage(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                          source_id: Annotated[str, Form(pattern=node_sources.SOURCE_ID_PATTERN)]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        node_report_access(db, user, project_id)
    try:
        sources, _ = node_sources.discover_for(project_id)
        source = next((item for item in sources if item.id == source_id and item.format == "oval-syschar"), None)
        if source is None:
            raise node_sources.SourceError("Источник характеристик не найден.", 404)
        if not source.definitions:
            raise CatalogError("Для этого источника не заданы определения OVAL.")
        facts, _ = read_verified_node_export(source, oval.MAX_RESULTS_FILE)
        rules, _ = node_sources.read_definitions(source.definitions, oval.MAX_DEFINITIONS_FILE,
                                                platform=source.platform)
        characteristics = oval_evaluator.characteristics_document(facts)
        info = characteristics.find("s:system_info", oval.NS)
        oval.validate_node(oval.system_metadata(info), source.platform, source.expected_hostname, source.asset)
        scope = oval_evaluator.coverage(oval_evaluator.definitions_document(rules), characteristics)
    except (node_sources.SourceError, CatalogError) as exc:
        return node_reports_page(request, project_id, user, message=str(exc), status_code=getattr(exc, "status", 422))
    return node_reports_page(request, project_id, user, asset=source.asset,
                             coverage_preview={"source": source.name, **scope})


def fetch_node_report(source, *, track_stages=False):
    imported = False
    def outcome(data, report, message, status, evidence):
        result = (data, report, message, status, evidence)
        return (*result, imported) if track_stages else result

    try:
        if source.format == folder_snapshots.FORMAT and (not track_stages or not source.collector_keys):
            raise CatalogError("Для снимка Windows используйте задание «Оценка подписанных выгрузок».")
        limit = {"inventory": applicability.MAX_REPORT, folder_snapshots.FORMAT: folder_snapshots.MAX_BYTES}.get(
            source.format, oval.MAX_RESULTS_FILE)
        data, evidence = read_verified_node_export(source, limit)
        imported = True
        if source.format == folder_snapshots.FORMAT:
            try:
                report = folder_snapshots.parse(data, source.asset, source.expected_hostname)
            except (TypeError, AttributeError, OverflowError) as exc:
                raise CatalogError("Некорректные поля снимка Windows.") from exc
        elif source.format == "inventory":
            report = applicability.parse(data)
            node_sources.validate_inventory(source, report)
        else:
            if source.format == "oval-syschar":
                if not source.definitions:
                    raise CatalogError("Для этого источника не заданы определения OVAL.")
                rules, verification = node_sources.read_definitions(source.definitions, oval.MAX_DEFINITIONS_FILE,
                                                                   platform=source.platform)
                data, report = oval_evaluator.evaluate(data, rules, platform=source.platform)
                if verification is not None:
                    report["evaluation"]["signature"] = verification
            elif isinstance(source.definitions, (node_sources.SignedDefinitions, node_sources.ProfileDefinitions)):
                rules, verification = node_sources.read_definitions(source.definitions, oval.MAX_DEFINITIONS_FILE,
                                                                   platform=source.platform)
                report = oval.parse(data, oval_evaluator.definitions_document(rules))
                report["evaluation"] = {"mode": "imported-with-definitions",
                                        "definitions_sha256": sha256(rules), "signature": verification}
            else:
                report = oval.parse(data)
            oval.validate_node(report, source.platform, source.expected_hostname, source.asset)
    except node_sources.SourceError as exc:
        return outcome(None, None, str(exc), exc.status, None)
    except CatalogError as exc:
        return outcome(None, None, str(exc), 422, None)
    except ValidationError:
        return outcome(None, None, "JSON не соответствует формату инвентаризации AuditLedger.", 422, None)
    return outcome(data, report, "", 200, evidence)


@app.post("/projects/{project_id}/network/node-reports/pull")
def pull_node_reports(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                      source_id: Annotated[str, Form(pattern=node_sources.SOURCE_ID_PATTERN)] = "",
                      scope: Annotated[str, Form(max_length=128)] = ""):
    auth.csrf_check(user, csrf)
    with connect() as db:
        node_report_access(db, user, project_id)
    root = f"/projects/{project_id}/network"
    scope = scope.strip()
    try:
        if bool(source_id) == bool(scope):
            raise node_sources.SourceError("Выберите один источник или диапазон.", 422)
        configured, _ = node_sources.discover_for(project_id)
        sources = ([source for source in configured if source.id == source_id] if source_id
                   else node_sources.select_range(configured, scope))
        if not sources:
            raise node_sources.SourceError("Подходящих источников в проекте нет.", 404)
    except node_sources.SourceError as exc:
        return node_reports_page(request, project_id, user, scope=scope, message=str(exc), status_code=exc.status)

    outcomes = collect_node_reports(project_id, user, sources)
    if source_id and outcomes[0]["link"]:
        return RedirectResponse(outcomes[0]["link"], 303)
    return node_reports_page(request, project_id, user, scope=scope, batch=outcomes,
                             status_code=outcomes[0]["status"] if source_id else 200)


def collect_node_reports(project_id, user, sources, *, administrator_only=False, parallelism=4, operation_id=None,
                         catalog_revisions=None):
    root = f"/projects/{project_id}/network"
    completed = {}
    attempted_at = datetime.now(timezone.utc)
    track_stages = operation_id is not None
    with ThreadPoolExecutor(max_workers=min(parallelism, len(sources))) as pool:
        pending = {pool.submit(fetch_node_report, source, track_stages=track_stages): source for source in sources}
        for future in as_completed(pending):
            source = pending.pop(future)
            data, report, message, status, evidence, *stages = future.result()
            outcome = {"source": source.name, "source_key": source.id, "asset": source.asset, "message": message,
                       "link": "", "status": status}
            if track_stages:
                outcome.update(imported=stages[0], origin=source.format, evaluated=False)
            with connect() as db:
                if track_stages and not db.execute("""
                    SELECT id FROM server_operations WHERE id = %s AND project_id = %s AND status = 'running'
                    FOR SHARE
                """, (operation_id, project_id)).fetchone():
                    raise CatalogError("Этот запуск уже завершён.")
                node_report_access(db, user, project_id)
                if administrator_only:
                    auth.access(db, user, project_id, ("administrator",))
                if data is not None:
                    if source.format == folder_snapshots.FORMAT:
                        if db.execute("SELECT 1 FROM managed_inventory_snapshots WHERE operation_id = %s AND asset = %s",
                                      (operation_id, source.asset)).fetchone():
                            status = outcome["status"] = 409
                            message = outcome["message"] = "В этом запуске уже сохранён снимок для данного адреса."
                        else:
                            saved = folder_snapshots.store(db, operation_id, project_id, source, report, evidence,
                                                           catalog_revisions=catalog_revisions)
                            outcome["link"] = f"{root}/managed-inventory?report={saved}"
                    elif source.format == "inventory":
                        saved = save_applicability_report(db, project_id, user["id"], data, report, source, evidence,
                                                          catalog_revisions=catalog_revisions)
                        outcome["link"] = f"{root}/applicability?report_id={saved}"
                    else:
                        saved = save_oval_report(db, project_id, user["id"], source.asset, source.platform,
                                                "source:" + source.id, source.name, data, report, evidence)
                        outcome["link"] = f"{root}/node-reports?report_id={saved}"
                    if track_stages:
                        outcome["evaluated"] = bool(outcome["link"]) and source.format != "oval-results"
                db.execute("""
                    INSERT INTO node_read_outcomes(project_id, source_key, asset, source_name, status, message, attempted_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (project_id, source_key) DO UPDATE SET
                        asset = EXCLUDED.asset, source_name = EXCLUDED.source_name, status = EXCLUDED.status,
                        message = EXCLUDED.message, attempted_at = EXCLUDED.attempted_at
                    WHERE node_read_outcomes.attempted_at <= EXCLUDED.attempted_at
                """, (project_id, source.id, source.asset, source.name, status, message, attempted_at))
                if track_stages:
                    db.execute("""
                        INSERT INTO project_task_receipts(operation_id, source_key, outcome)
                        VALUES (%s, %s, %s)
                    """, (operation_id, source.id, Jsonb(outcome)))
            completed[source.id] = outcome
    return [completed[source.id] for source in sources]


def applicability_page(request, project_id, user, asset="", report_id=None, scenario=None, message=None):
    with connect() as db:
        role = auth.access(db, user, project_id)
        training = db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]
        reports = db.execute("""
            SELECT id, asset, created_at, inventory->>'completeness' AS completeness,
                   inventory->>'method' AS method
            FROM applicability_reports WHERE project_id = %s AND (%s = '' OR asset = %s)
            ORDER BY created_at DESC, id DESC LIMIT 20
        """, (project_id, asset, asset)).fetchall()
        selected = None
        if report_id is not None:
            selected = db.execute("""
                SELECT id, asset, ruleset, inventory, results, input_sha256, created_at, collector_evidence
                FROM applicability_reports WHERE project_id = %s AND id = %s
            """, (project_id, report_id)).fetchone()
            if selected is None:
                raise HTTPException(404, "Отчёт не найден")
    if scenario:
        selected = applicability_demo.run(scenario)
    return context(request, "applicability.html", project_id=project_id, user=user, asset=asset,
                   can_write=not training and role in auth.WRITERS, reports=reports, selected=selected,
                   scenario=scenario, message=message)


@app.get("/projects/{project_id}/network/applicability")
def applicability_view(request: Request, project_id: UUID, user: User,
                       asset: Annotated[str, Query(max_length=160)] = "", report_id: UUID | None = None,
                       scenario: Literal["affected", "patched", "incomplete"] | None = None):
    return applicability_page(request, project_id, user, asset, report_id, scenario)


@app.get("/projects/{project_id}/network/applicability/example")
def applicability_example(project_id: UUID, user: User):
    with connect() as db:
        auth.access(db, user, project_id)
    inventory = applicability_demo.run("affected")["inventory"]
    return JSONResponse(inventory, headers={"Content-Disposition": 'attachment; filename="inventory-example.json"'})


def active_catalog_revisions(db):
    return {row["name"]: str(row["active_revision"]) for row in db.execute("""
        SELECT name, active_revision FROM catalog_sources
        WHERE name IN ('bdu', 'bda', 'cve') AND active_revision IS NOT NULL
    """).fetchall()}


def save_applicability_report(db, project_id, submitter, data, inventory, source=None, evidence=None, *,
                              catalog_revisions=None):
    references = sorted({check.reference for check in inventory.checks})
    revisions = active_catalog_revisions(db) if catalog_revisions is None else catalog_revisions
    rows = db.execute("""
        SELECT r.external_id, r.normalized, r.revision_id::text AS revision, r.sha256, v.revision_label, v.coverage
        FROM catalog_revisions AS v
        JOIN catalog_records AS r ON r.revision_id = v.id
        WHERE v.id = ANY(%s) AND r.external_id = ANY(%s)
    """, ([UUID(value) for value in revisions.values()], references)).fetchall()
    evaluated = applicability.evaluate(inventory, {row["external_id"]: row for row in rows})
    facts = inventory.model_dump(mode="json")
    if source is not None:
        facts["import_source"] = {"id": source.id, "name": source.name, "platform": source.platform}
    saved = db.execute("""
        INSERT INTO applicability_reports(project_id, submitter, asset, input_sha256, ruleset, inventory, results,
                                          collector_evidence)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
    """, (project_id, submitter, inventory.asset, sha256(data), applicability.RULESET,
          Jsonb(facts), Jsonb(evaluated), Jsonb(evidence) if evidence else None)).fetchone()
    db.execute("""
        INSERT INTO audit_events(project_id, user_id, event, object_id)
        VALUES (%s, %s, 'applicability_report_created', %s)
    """, (project_id, submitter, saved["id"]))
    return saved["id"]

@app.post("/projects/{project_id}/network/applicability")
def upload_applicability_report(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
                                report: BinaryUpload):
    auth.csrf_check(user, csrf)
    try:
        with connect() as db:
            auth.access(db, user, project_id, auth.WRITERS)
            if db.execute("SELECT training FROM projects WHERE id = %s", (project_id,)).fetchone()["training"]:
                raise HTTPException(422, "Для импорта выберите рабочий проект.")
            data = report.file.read(applicability.MAX_REPORT + 1)
            if len(data) > applicability.MAX_REPORT:
                raise CatalogError("Файл слишком велик")
            inventory = applicability.parse(data)
            saved = save_applicability_report(db, project_id, user["id"], data, inventory)
    except (CatalogError, ValidationError) as exc:
        message = "Проверьте формат JSON-инвентаризации и размер файла."
        if isinstance(exc, ValidationError):
            field = exc.errors(include_input=False, include_context=False, include_url=False)[0]["loc"]
            if field:
                message += " Поле " + ".".join(str(part) for part in field) + "."
        response = applicability_page(request, project_id, user, message=message)
        response.status_code = 422
        return response
    return RedirectResponse(f"/projects/{project_id}/network/applicability?report_id={saved}", 303)


@app.post("/projects/{project_id}/assets")
def asset_form(project_id: UUID, user: User, csrf: Annotated[str, Form()],
               label: Annotated[str, Form(min_length=1, max_length=120)]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        insert_asset(db, project_id, user["id"], AssetInput(label=label))
    return RedirectResponse(f"/projects/{project_id}", 303)


@app.post("/projects/{project_id}/runs")
def run_form(request: Request, project_id: UUID, user: User, csrf: Annotated[str, Form()],
             asset_id: Annotated[UUID, Form()], snapshot: BinaryUpload):
    auth.csrf_check(user, csrf)
    try:
        data = Snapshot.model_validate_json(snapshot.file.read(MAX_BODY + 1))
    except ValidationError:
        response = project_page(request, user, project_id, "Файл не соответствует формату снимка v1.")
        response.status_code = 422
        return response
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        run = queue.create_run(db, project_id, user["id"], RunInput(asset_id=asset_id, snapshot=data), PACK)
    return RedirectResponse(f"/projects/{project_id}/runs/{run['id']}", 303)


@app.get("/projects/{project_id}/runs/{run_id}")
def run_view(request: Request, project_id: UUID, run_id: UUID, user: User):
    with connect() as db:
        role = auth.access(db, user, project_id)
        run = detail(db, project_id, run_id)
    return context(request, "run.html", user=user, run=run, can_write=role in auth.WRITERS)


@app.post("/projects/{project_id}/runs/{run_id}/cancel")
def cancel_form(project_id: UUID, run_id: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        queue.cancel(db, run_id, project_id, user["id"])
    return RedirectResponse(f"/projects/{project_id}/runs/{run_id}", 303)


@app.post("/projects/{project_id}/runs/{run_id}/reassess")
def reassess_form(project_id: UUID, run_id: UUID, user: User, csrf: Annotated[str, Form()]):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        launch = queue.reassess(db, project_id, user["id"], run_id, PACK)
    return RedirectResponse(f"/projects/{project_id}/runs/{launch['id']}", 303)


@app.get("/api/v1/session")
def session(user: User):
    return {"username": user["username"], "csrf": user["csrf"]}


@app.get("/api/v1/projects")
def projects_api(user: User):
    with connect() as db:
        return visible_projects(db, user)


def visible_projects(db, user):
    return db.execute("""
        SELECT p.id, p.name, p.training, coalesce(m.role, 'observer') AS role
        FROM projects p LEFT JOIN memberships m ON m.project_id = p.id AND m.user_id = %s
        WHERE m.user_id IS NOT NULL OR %s ORDER BY p.name, p.id LIMIT 100
    """, (user["id"], auth.shared_projects())).fetchall()


@app.post("/api/v1/projects/{project_id}/assets", status_code=201)
def asset_api(project_id: UUID, user: User, payload: AssetInput, csrf: CSRF = None):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        return insert_asset(db, project_id, user["id"], payload)


async def run_payload(request: Request, payload: RunInput) -> RunInput:
    # FastAPI has decoded the model already. The cached body still contains duplicate names.
    try:
        RunInput.check_json_names(await request.body())
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc
    return payload


@app.post("/api/v1/projects/{project_id}/runs", status_code=201)
def run_api(project_id: UUID, user: User, payload: Annotated[RunInput, Depends(run_payload)], csrf: CSRF = None):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        return queue.create_run(db, project_id, user["id"], payload, PACK)


@app.get("/api/v1/projects/{project_id}/runs/{run_id}")
def detail_api(project_id: UUID, run_id: UUID, user: User):
    with connect() as db:
        auth.access(db, user, project_id)
        return detail(db, project_id, run_id)


@app.post("/api/v1/projects/{project_id}/runs/{run_id}/cancel")
def cancel_api(project_id: UUID, run_id: UUID, user: User, csrf: CSRF = None):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        return queue.cancel(db, run_id, project_id, user["id"])


@app.post("/api/v1/projects/{project_id}/runs/{run_id}/reassess", status_code=201)
def reassess_api(project_id: UUID, run_id: UUID, user: User, csrf: CSRF = None):
    auth.csrf_check(user, csrf)
    with connect() as db:
        auth.access(db, user, project_id, auth.WRITERS)
        return queue.reassess(db, project_id, user["id"], run_id, PACK)


def safe_cell(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@")) or
                                  value.startswith(("\r", "\t", "\n"))):
        return "'" + value
    return value


@app.get("/api/v1/projects/{project_id}/runs/{run_id}/report.json")
def report_json(project_id: UUID, run_id: UUID, user: User):
    result = JSONResponse(jsonable_encoder(detail_api(project_id, run_id, user)))
    return protected_files.download(result.body, "application/json", f"{run_id}.json")


@app.get("/api/v1/projects/{project_id}/runs/{run_id}/report.csv")
def report_csv(project_id: UUID, run_id: UUID, user: User):
    run = detail_api(project_id, run_id, user)
    stream = io.StringIO()
    writer = csv.writer(stream)
    keys = ("rule_id", "rule_version", "title", "status", "reason", "actual", "expected", "severity")
    writer.writerow(("asset", "captured_at", "collector", "operation", "pack_version", *keys, "evidence_sha256"))
    for row in run["results"]:
        writer.writerow([safe_cell(value) for value in
                         (run["label"], run["captured_at"].isoformat(), run["collector"], run["operation"],
                          run["rule_pack_version"],
                          *(row[key] for key in keys), (row["evidence"] or {}).get("sha256"))])
    return protected_files.download(stream.getvalue(), "text/csv", f"{run_id}.csv")


@app.get("/api/v1/catalog")
def catalog_api(user: User, source: Annotated[str, Query(max_length=24)],
                limit: Annotated[int, Query(ge=1, le=100)] = 40,
                after: Annotated[str, Query(max_length=140)] = "", revision: UUID | None = None):
    with connect() as db:
        result = catalog_browser.page(db, source, limit, after, revision)
    if result["revision"]:
        del result["revision"]["created_at"]
    return result


@app.get("/catalog")
def catalog_view(request: Request, user: User, source: Annotated[str, Query(max_length=24)],
                 after: Annotated[str, Query(max_length=140)] = "", revision: UUID | None = None,
                 identifier: Annotated[str, Query(max_length=140)] = "",
                 kind: Annotated[str, Query(max_length=60)] = "",
                 product: Annotated[str, Query(max_length=140)] = "",
                 version: Annotated[str, Query(max_length=140)] = "",
                 platform: Annotated[str, Query(max_length=140)] = "",
                 severity: Literal["", "critical", "high", "medium", "low", "none"] = "",
                 vector: Annotated[str, Query(max_length=140)] = "",
                 cwe: Annotated[str, Query(pattern=r"^(?:CWE-[0-9]{1,9})?$")] = "",
                 since: Annotated[str, Query(max_length=10)] = "", until: Annotated[str, Query(max_length=10)] = ""):
    try:
        start = date.fromisoformat(since) if since else None
        end = date.fromisoformat(until) if until else None
    except ValueError as exc:
        raise HTTPException(422, "Укажите даты в формате ГГГГ-ММ-ДД") from exc
    if start and end and start > end:
        raise HTTPException(422, "Дата начала позже даты окончания")
    filters = dict(identifier=identifier.strip(), kind=kind, product=product.strip(), version=version.strip(),
                   platform=platform.strip(), severity=severity, vector=vector.strip(), cwe=cwe, since=start, until=end)
    try:
        with connect() as db:
            result = catalog_browser.page(db, source, 40, after, revision, filters)
    except psycopg.errors.QueryCanceled as exc:
        raise HTTPException(503, "Поиск занял слишком много времени. Уточните идентификатор или диапазон.") from exc
    for row in result["records"]:
        row["title"] = catalog_browser.title(row)
    return context(request, "catalog.html", user=user, catalog=result, names=catalog_browser.NAMES,
                   kinds=catalog_browser.KINDS, filters=filters, url=catalog_browser.url,
                   facets=catalog_browser.PATHS.get(source, {}), field_labels=catalog_browser.FIELDS,
                   severities=catalog_browser.SEVERITY_LABELS)


@app.get("/catalog/record/{revision}")
def catalog_record(request: Request, user: User, revision: UUID, source: Annotated[str, Query(max_length=24)],
                   identifier: Annotated[str, Query(max_length=140, min_length=1)]):
    try:
        with connect() as db:
            item = catalog_browser.detail(db, source, revision, identifier, user["id"])
    except psycopg.errors.QueryCanceled as exc:
        raise HTTPException(503, "Открытие карточки превысило лимит времени. Повторите запрос.") from exc
    return context(request, "catalog_record.html", user=user, source=source, item=item,
                   fields=catalog_browser.FIELDS, names=catalog_browser.NAMES,
                   kinds=catalog_browser.KINDS, statuses=remediation.STATUS_LABELS, url=catalog_browser.url)


@app.post("/catalog/record/{revision}/remediation")
def catalog_remediation(user: User, revision: UUID, csrf: Annotated[str, Form()],
                        source: Annotated[str, Form(max_length=24)], identifier: Annotated[str, Form(max_length=140)],
                        project: Annotated[UUID, Form()], report: Annotated[UUID, Form()],
                        due: Annotated[date, Form()], note: Annotated[str, Form(min_length=1, max_length=600)]):
    auth.csrf_check(user, csrf)
    if not note.strip():
        raise HTTPException(422, "Добавьте комментарий к сроку")
    with connect() as db:
        remediation.save(db, user, project, source, revision, identifier, report, due, note.strip())
    return RedirectResponse(catalog_browser.url(f"/catalog/record/{revision}", source=source, identifier=identifier)
                            + "#remediation", status_code=303)


@app.get("/catalog/compare")
def catalog_compare(request: Request, user: User, source: Annotated[str, Query(max_length=24)],
                    baseline: UUID | None = None, current: UUID | None = None,
                    after: Annotated[str, Query(max_length=140)] = "",
                    change: Literal["", "added", "changed", "absent"] = ""):
    try:
        with connect() as db:
            comparison = catalog_browser.compare(db, source, baseline, current, after, change)
    except psycopg.errors.QueryCanceled as exc:
        raise HTTPException(503, "Сравнение редакций превысило лимит времени.") from exc
    return context(request, "catalog_compare.html", user=user, source=source, delta=comparison, change=change,
                   names=catalog_browser.NAMES, url=catalog_browser.url)


@app.get("/projects/{project_id}/network/remediation")
def remediation_view(request: Request, project_id: UUID, user: User,
                     after_due: date | None = None, after_id: UUID | None = None):
    if (after_due is None) != (after_id is None):
        raise HTTPException(422, "Неполный указатель страницы")
    with connect() as db:
        auth.access(db, user, project_id)
        rows, more = remediation.project_deadlines(db, project_id, (after_due or date.min, after_id or UUID(int=0)))
    return context(request, "remediation.html", user=user, rows=rows,
                   statuses=remediation.STATUS_LABELS, url=catalog_browser.url, more=more,
                   source_for=applicability.source_for)


@app.get("/api/v1/catalog/{revision}/document")
def catalog_document(user: User, revision: UUID, name: Annotated[str, Query(max_length=240)]):
    from .sources.archives import safe_path

    if not safe_path(name):
        raise HTTPException(422, "Недопустимое имя документа")
    with connect() as db:
        doc = db.execute("""
            SELECT original, sha256 FROM catalog_documents WHERE revision_id = %s AND original_name = %s
        """, (revision, name)).fetchone()
    if not doc:
        raise HTTPException(404, "Документ не найден")
    return Response(doc["original"], media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{name.rsplit("/", 1)[-1]}"',
        "X-Content-SHA256": doc["sha256"],
    })


def worker_auth(request: Request, authorization: Annotated[str | None, Header()] = None):
    secret = os.getenv("AUDIT_WORKER_TOKEN", "")
    if not request.client or request.client.host not in ("127.0.0.1", "::1"):
        raise HTTPException(403, "API исполнителя доступен на loopback")
    if len(secret) < 32:
        raise HTTPException(503, "Ключ исполнителя не настроен")
    if not authorization or not hmac.compare_digest(authorization.encode(), b"Bearer " + secret.encode()):
        raise HTTPException(401, "Неверный ключ исполнителя")


@app.post("/internal/v1/lease", dependencies=[Depends(worker_auth)])
def worker_lease(call: WorkerCall):
    with connect() as db:
        return {"job": queue.lease(db, call.worker)}


@app.post(endpoint_agents.POLL_PATH, include_in_schema=False)
def endpoint_poll(request: Request):
    try:
        return endpoint_agents.poll(request)
    except endpoint_agents.RETRYABLE_DATABASE_ERRORS:
        return database_unavailable_response()


@app.post(endpoint_agents.RESULT_PREFIX + "{request_id}", include_in_schema=False)
async def endpoint_result(request: Request, request_id: UUID):
    try:
        agent = await run_in_threadpool(endpoint_agents.authenticate, request)
        return await run_in_threadpool(endpoint_agents.accept, agent, request_id, await request.body())
    except endpoint_agents.RETRYABLE_DATABASE_ERRORS:
        return database_unavailable_response()


@app.post("/internal/v1/runs/{run_id}/heartbeat", dependencies=[Depends(worker_auth)])
def worker_heartbeat(run_id: UUID, call: LeaseCall):
    with connect() as db:
        return queue.heartbeat(db, run_id, call)


@app.post("/internal/v1/runs/{run_id}/complete", dependencies=[Depends(worker_auth)])
def worker_complete(run_id: UUID, call: CompleteCall):
    with connect() as db:
        return queue.complete(db, run_id, call)


@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    return JSONResponse({"detail": "Входные данные не соответствуют контракту"}, 422)


@app.exception_handler(DatabaseUnavailable)
async def database_unavailable(_request, _exc):
    return database_unavailable_response()
