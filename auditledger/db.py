import hashlib
import os
import re
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.rows import dict_row


ROOT = Path(__file__).resolve().parent.parent
RUNTIME_ROLE = "audit_runtime"


class DatabaseUnavailable(psycopg.OperationalError):
    """A PostgreSQL connection could not be opened."""


def connect(*, autocommit=False):
    try:
        return psycopg.connect(
            os.environ["AUDIT_DATABASE_URL"], row_factory=dict_row,
            autocommit=autocommit, connect_timeout=5,
            options="-c statement_timeout=15000 -c lock_timeout=5000",
        )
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
