import hashlib
import os
import re
from contextlib import ExitStack, contextmanager
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.rows import dict_row


ROOT = Path(__file__).resolve().parent.parent
RUNTIME_ROLE = "audit_runtime"


class DatabaseUnavailable(psycopg.OperationalError):
    """Не удалось открыть соединение с PostgreSQL."""


_WEB_POOL = None
_CONNECTION = {
    "row_factory": dict_row, "connect_timeout": 5,
    "options": "-c statement_timeout=15000 -c lock_timeout=5000",
}


def _reset_web_session(db):
    # The pool rolls back any unfinished transaction before reset. DISCARD ALL
    # also releases advisory locks, prepared statements and temporary objects.
    db.autocommit = True
    try:
        db.execute("DISCARD ALL", prepare=False)
    finally:
        db.autocommit = False


@contextmanager
def web_pool(*, max_size=8):
    """Use a bounded pool only for the lifetime of the HTTP process."""
    from psycopg_pool import ConnectionPool

    global _WEB_POOL
    if _WEB_POOL is not None:
        raise RuntimeError("The HTTP database pool is already active")
    dsn = os.getenv("AUDIT_DATABASE_URL")
    if not dsn:
        yield
        return
    with ConnectionPool(
        dsn, kwargs={**_CONNECTION, "prepare_threshold": None},
        min_size=0, max_size=max_size, max_idle=30, max_lifetime=120, timeout=5,
        check=ConnectionPool.check_connection, reset=_reset_web_session, open=False,
    ) as pool:
        _WEB_POOL = pool
        try:
            yield
        finally:
            _WEB_POOL = None


@contextmanager
def _web_connection(pool):
    # Only translate acquisition failures. Keep query errors visible to callers.
    with ExitStack() as stack:
        try:
            db = stack.enter_context(pool.connection())
        except psycopg.OperationalError as exc:
            raise DatabaseUnavailable("Не удалось подключиться к PostgreSQL.") from exc
        yield db


def connect(*, autocommit=False):
    dsn = os.environ["AUDIT_DATABASE_URL"]
    pool = _WEB_POOL
    if pool is not None and not autocommit and dsn == pool.conninfo:
        return _web_connection(pool)
    # Direct connections (CLI, background jobs) may time out while Windows
    # creates a PostgreSQL backend. Retry only before obtaining a connection.
    # Never replay a transaction, an authentication error, or a pool timeout.
    try:
        try:
            return psycopg.connect(dsn, autocommit=autocommit, **_CONNECTION)
        except psycopg.errors.ConnectionTimeout:
            return psycopg.connect(dsn, autocommit=autocommit, **_CONNECTION)
    except psycopg.OperationalError as exc:
        raise DatabaseUnavailable("Не удалось подключиться к PostgreSQL.") from exc


def migrate(*, through=None):
    paths = sorted((ROOT / "migrations").glob("*.sql"))
    supplied = {path.name for path in paths}
    if not paths:
        raise RuntimeError("No database migrations found in this package.")
    if through is not None and through not in supplied:
        raise RuntimeError(f"Unknown database migration: {through}")
    with connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(80477101)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                name text PRIMARY KEY, sha256 text NOT NULL,
                installed_at timestamptz NOT NULL DEFAULT now()
            )
        """)
        applied = {row["name"]: row["sha256"] for row in db.execute("SELECT name, sha256 FROM schema_migrations")}
        unrecognized = applied.keys() - supplied
        if unrecognized:
            raise RuntimeError(f"Package lacks applied database migrations: {', '.join(sorted(unrecognized))}")
        for path in paths:
            content = path.read_bytes()
            digest = hashlib.sha256(content.replace(b"\r\n", b"\n")).hexdigest()
            current = applied.get(path.name)
            if current:
                if current != digest:
                    raise RuntimeError(f"Applied migration changed: {path.name}")
            else:
                db.execute(content.decode("utf-8"), prepare=False)
                db.execute("INSERT INTO schema_migrations VALUES (%s, %s)", (path.name, digest))
            if path.name == through:
                break


def provision_runtime(db, password, *, username=RUNTIME_ROLE):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", password) or password == db.info.password:
        raise ValueError("Для AUDIT_DB_APP_PASSWORD задайте отдельный случайный URL-безопасный пароль.")
    db.execute("SELECT pg_advisory_xact_lock(80477101)")
    existing = db.execute("""
        SELECT r.rolcanlogin, r.rolsuper OR r.rolinherit OR r.rolcreaterole OR r.rolcreatedb
               OR r.rolreplication OR r.rolbypassrls OR EXISTS (
                   SELECT 1 FROM pg_auth_members WHERE member = r.oid
               ) AS privileged
        FROM pg_roles r WHERE r.rolname = %s
    """, (username,)).fetchone()
    if existing and (existing["privileged"] or not existing["rolcanlogin"]):
        raise ValueError("Роль приложения PostgreSQL уже существует с несовместимыми правами.")
    identifier = sql.Identifier(username)
    if existing is None:
        db.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT").format(identifier))
    verifier = db.pgconn.encrypt_password(password.encode(), username.encode(), b"scram-sha-256").decode("ascii")
    db.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(identifier, sql.Literal(verifier)))
    db.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(db.info.dbname), identifier))
    if db.execute("""
        SELECT has_schema_privilege(%s, 'public', 'CREATE') OR
               has_database_privilege(%s, current_database(), 'CREATE') OR EXISTS (
                   SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                   JOIN pg_roles r ON r.oid = c.relowner
                   WHERE n.nspname = 'public' AND r.rolname = %s
               ) AS can_change_schema
    """, (username, username, username)).fetchone()["can_change_schema"]:
        raise ValueError("Роль приложения не должна владеть объектами или создавать их в рабочей схеме PostgreSQL.")
    for statement in (
        "GRANT USAGE ON SCHEMA public TO {}",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}",
        "GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {}",
        "REVOKE INSERT, UPDATE, DELETE ON public.schema_migrations FROM {}",
        "REVOKE UPDATE, DELETE ON public.audit_events FROM {}",
    ):
        db.execute(sql.SQL(statement).format(identifier))
