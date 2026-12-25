import hmac
import os
import re
import secrets
from hashlib import scrypt
from pathlib import Path
from unicodedata import normalize

from fastapi import HTTPException, Request
from psycopg.errors import UniqueViolation

from . import http_settings, mfa
from .db import connect
from .model import sha256


COOKIE = "audit_session"
SECURE_COOKIE = "__Host-audit_session"
ROLES = ("administrator", "operator", "analyst", "observer")
WRITERS = ROLES[:2]
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
USERNAME = re.compile(r"[A-Za-z0-9_.-]{2,64}")
SESSION_SECONDS = 8 * 60 * 60
MIN_IDLE_MINUTES = 1
MAX_IDLE_MINUTES = SESSION_SECONDS // 60
FIRST_ACCOUNT = "Admin"
FIRST_PASSWORD = "Admin"
FIRST_LOGIN_PATHS = {"/", "/account", "/account/password", "/logout", "/session/activity"}
PASSWORD_MIN = 15
PASSWORD_MAX = 256
COMMON_PASSWORDS = frozenset({
    "123456789012345", "1234567890123456", "passwordpassword", "adminadminadmin",
    "administrator123", "qwertyuiopasdfgh", "qwerty1234567890",
})
ACCOUNT_EVENTS = {
    "login": "Вход в систему",
    "login_failed": "Неудачная попытка входа",
    "logout": "Выход из системы",
    "sessions_revoked": "Все сеансы завершены",
    "session_idle_timeout_changed": "Изменено время автоматического выхода",
    "password_changed": "Пароль изменён",
    "snapshot_folder_path_changed": "Изменена папка подписанных снимков",
    "account_disabled": "Учётная запись заблокирована",
    "account_enabled": "Учётная запись разблокирована",
    "account_created": "Создана учётная запись с временным паролем",
    "account_updated": "Обновлены параметры учётной записи",
    "server_admin_granted": "Назначена роль администратора сервера",
    "server_admin_revoked": "Роль администратора сервера отозвана",
    "mfa_prepared": "Подготовлено подключение второго фактора",
    "mfa_activated": "Подключён второй фактор",
    "mfa_failed": "Второй фактор не подтверждён",
    "mfa_recovery": "Использован резервный код",
    "mfa_disabled": "Отключён второй фактор учётной записи",
    "mfa_policy_required": "Включена обязательная MFA для администраторов",
    "mfa_policy_optional": "MFA для администраторов сделана необязательной",
}


def make_password(password, salt=None):
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024**2)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password, stored):
    salt = bytes.fromhex(stored.split(":", 1)[0]) if stored else bytes(16)
    candidate = make_password(password, salt)
    return bool(stored and hmac.compare_digest(candidate, stored))


def password_key(value):
    return normalize("NFC", value).casefold()


def validate_new_password(username, password, confirmation):
    if (not PASSWORD_MIN <= len(normalize("NFC", password)) <= PASSWORD_MAX or
            len(password) > PASSWORD_MAX or password != confirmation):
        raise ValueError(f"Введите пароль от {PASSWORD_MIN} до {PASSWORD_MAX} символов и повторите его.")
    candidate = password_key(password)
    blocked = candidate in COMMON_PASSWORDS or candidate == password_key(username) or len(set(candidate)) == 1
    if name := os.getenv("AUDIT_PASSWORD_BLOCKLIST_FILE"):
        path = Path(name)
        try:
            if not path.is_absolute():
                raise ValueError("Blocklist path")
            with path.open("rb") as stream:
                raw = stream.read(8 * 1024**2 + 1)
            if len(raw) > 8 * 1024**2:
                raise ValueError("Blocklist size")
            blocked = blocked or any(candidate == password_key(line) for line in raw.decode("utf-8-sig").splitlines())
        except (OSError, ValueError) as exc:
            raise ValueError("Серверный список запрещённых паролей недоступен или повреждён.") from exc
    if blocked:
        raise ValueError("Этот пароль легко подобрать. Выберите другую парольную фразу.")


def session_cookie(request):
    return SECURE_COOKIE if request.url.scheme == "https" else COOKIE


def consume_attempt(username, address, purpose=""):
    with connect() as db:
        _consume_attempt(db, username, address, purpose)


def _consume_attempt(db, username, address, purpose=""):
    keys = [sha256((purpose + key).encode()) for key in ("ip:" + address, "user:" + username.casefold())]
    # Commit before returning or raising a rate-limit response, even if a later check fails.
    with db.transaction():
        for key in keys:
            attempts = db.execute("""
                INSERT INTO login_limits VALUES (%s, now(), 1)
                ON CONFLICT (fingerprint) DO UPDATE SET
                    attempts = CASE WHEN login_limits.window_start < now() - interval '5 minutes'
                               THEN 1 ELSE LEAST(login_limits.attempts + 1, 16) END,
                    window_start = CASE WHEN login_limits.window_start < now() - interval '5 minutes'
                                   THEN now() ELSE login_limits.window_start END
                RETURNING attempts
            """, (key,)).fetchone()["attempts"]
            if attempts > 15:
                break
    if attempts > 15:
        raise HTTPException(429, "Повторите вход через несколько минут", headers={"Retry-After": "300"})


def record_event(db, user_id, event):
    db.execute("INSERT INTO audit_events(user_id, event) VALUES (%s, %s)", (user_id, event))


def local_setup(request):
    ip, _ = http_settings.listener(os.getenv("AUDIT_HTTP_ADDR", http_settings.DEFAULT_ADDRESS))
    return (ip.is_loopback and request.client is not None and request.client.host in ("127.0.0.1", "::1")
            and request.url.hostname in ("127.0.0.1", "::1", "localhost")
            and not any(name in request.headers for name in (
                "forwarded", "via", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto")))


def login(username, password, address, *, allow_setup=False, secure_transport=False, otp=""):
    if len(username) > 64 or len(password) > PASSWORD_MAX or "\x00" in username:
        raise HTTPException(401, "Неверные данные входа")
    with connect() as db:
        _consume_attempt(db, username, address)
        with db.transaction():
            user = db.execute("""
                SELECT id, password_hash, disabled_at, must_change_password FROM users WHERE username = %s
            """, (username,)).fetchone()
            if user is None and allow_setup and username == FIRST_ACCOUNT and password == FIRST_PASSWORD:
                db.execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
                if not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                    user = db.execute("""
                        INSERT INTO users(username, password_hash, must_change_password, server_admin)
                        VALUES (%s, %s, true, true)
                        RETURNING id, password_hash, disabled_at, must_change_password
                    """, (username, make_password(password))).fetchone()
                    create_project(db, "Аудит инфраструктуры", user["id"])
        # scrypt must run without an open transaction. Recheck the saved hash
        # and account state under the existing row lock before creating a session.
        valid = verify_password(password, user["password_hash"] if user else None)
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        current = None
        if valid and user["disabled_at"] is None:
            require_mfa = mfa.required(db, lock="share")
            current = db.execute(f"""
                SELECT u.id, u.must_change_password, {mfa.ADMINISTRATOR} AS administrator,
                       a.user_id IS NOT NULL AS has_mfa, a.activated_at
                FROM users u LEFT JOIN account_mfa a ON a.user_id = u.id
                WHERE u.id = %s AND u.disabled_at IS NULL AND u.password_hash = %s
                AND (NOT u.must_change_password OR %s) FOR UPDATE OF u
            """, (user["id"], user["password_hash"],
                  allow_setup or secure_transport and password != FIRST_PASSWORD)).fetchone()
        state, location = "password", "/welcome"
        if current and current["must_change_password"]:
            location = "/account"
        elif current and current["activated_at"]:
            verified = mfa.method(db, current, otp)
            if verified:
                state = "verified"
                if verified == "recovery":
                    record_event(db, current["id"], "mfa_recovery")
            else:
                record_event(db, current["id"], "mfa_failed")
                current = None
        elif current and (current["has_mfa"] or require_mfa and current["administrator"]):
            state, location = "pending", "/account/mfa"
        if current:
            db.execute("""
                INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
                VALUES (%s, %s, %s, now() + make_interval(secs => %s), %s)
            """, (sha256(token.encode()), user["id"], csrf,
                  mfa.PENDING_SECONDS if state == "pending" else SESSION_SECONDS, state))
        record_event(db, user["id"] if user else None, "login" if current else "login_failed")
    if current is None:
        raise HTTPException(401, "Неверные данные входа")
    return token, location


def current_user(request: Request):
    return session_user(request)


def idle_minutes(db, *, lock=False):
    query = "SELECT minutes FROM session_idle_policy WHERE singleton"
    if lock:
        query += " FOR SHARE"
    return db.execute(query).fetchone()["minutes"]


def set_idle_minutes(db, actor, minutes):
    previous = db.execute("SELECT minutes FROM session_idle_policy WHERE singleton FOR UPDATE").fetchone()["minutes"]
    if minutes == previous:
        return
    # Удалять сеансы после любого из двух сроков, чтобы продление политики не восстанавливало доступ.
    db.execute("DELETE FROM sessions WHERE last_seen_at <= now() - make_interval(mins => %s)",
               (min(previous, minutes),))
    db.execute("UPDATE session_idle_policy SET minutes = %s WHERE singleton", (minutes,))
    record_event(db, actor, "session_idle_timeout_changed")


def session_user(request: Request, *, touch=True, csrf=None):
    token = request.cookies.get(session_cookie(request), "")
    if not TOKEN.fullmatch(token):
        raise HTTPException(401, "Войдите в систему")
    digest = sha256(token.encode())
    with connect() as db:
        minutes = idle_minutes(db, lock=True)
        user = db.execute(f"""
            SELECT u.id, u.username, u.must_change_password, u.server_admin, s.csrf, s.mfa_state,
                   CASE WHEN u.must_change_password THEN u.password_hash END AS first_password_hash,
                   {mfa.ADMINISTRATOR} AS administrator, a.user_id IS NOT NULL AS has_mfa,
                   s.last_seen_at < now() - interval '1 second' AS needs_touch,
                   extract(epoch FROM least(s.expires_at - now(),
                           s.last_seen_at + make_interval(mins => %s) - now()))::float AS session_seconds_left
            FROM sessions s JOIN users u ON s.user_id = u.id
            LEFT JOIN account_mfa a ON a.user_id = u.id
            WHERE s.token_hash = %s AND s.expires_at > now() AND u.disabled_at IS NULL
              AND s.last_seen_at > now() - make_interval(mins => %s)
        """, (minutes, digest, minutes)).fetchone()
        if user:
            first_hash = user.pop("first_password_hash")
            if first_hash and not local_setup(request) and (
                    request.url.scheme != "https" or verify_password(FIRST_PASSWORD, first_hash)):
                user = None
        if (user and not user["must_change_password"] and user["mfa_state"] == "password"
                and (user["has_mfa"] or user["administrator"] and mfa.required(db))):
            raise HTTPException(401, "Войдите заново и подтвердите второй фактор.")
        if user is None:
            raise HTTPException(401, "Войдите в систему")
        if user["must_change_password"] and request.url.path not in FIRST_LOGIN_PATHS:
            raise HTTPException(403, "Сначала смените начальный пароль в настройках учётной записи.")
        if (not user["must_change_password"] and user["mfa_state"] == "pending"
                and request.url.path not in mfa.MFA_PATHS):
            raise HTTPException(403, "Завершите настройку второго фактора.")
        if csrf is not None:
            csrf_check(user, csrf)
        if user.pop("needs_touch") and touch:
            updated = db.execute("""
                UPDATE sessions AS s SET last_seen_at = greatest(s.last_seen_at, now())
                FROM users AS u WHERE s.token_hash = %s AND s.user_id = u.id AND u.disabled_at IS NULL
                  AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(mins => %s)
                RETURNING extract(epoch FROM least(s.expires_at - now(),
                        s.last_seen_at + make_interval(mins => %s) - now()))::float AS session_seconds_left
            """, (digest, minutes, minutes)).fetchone()
            if not updated:
                raise HTTPException(401, "Войдите в систему")
            user.update(updated)
    return user


def reconfirm_mfa(db, user, password, otp, *, server_admin=False, policy_required=False):
    account = db.execute(f"""
        SELECT u.password_hash, u.server_admin, {mfa.ADMINISTRATOR} AS administrator
        FROM users u WHERE u.id = %s AND u.disabled_at IS NULL AND NOT u.must_change_password FOR UPDATE
    """, (user["id"],)).fetchone()
    if not account or server_admin and not account["server_admin"]:
        raise HTTPException(403, "Недостаточно прав для этой операции.")
    if policy_required and account["administrator"]:
        raise HTTPException(403, "Политика сервера требует MFA для администраторов.")
    if user["mfa_state"] != "verified":
        raise HTTPException(403, "Сначала подключите второй фактор и войдите с ним.")
    if not verify_password(password, account["password_hash"]):
        raise HTTPException(401, "Текущий пароль неверен.")
    if not re.fullmatch(r"[0-9]{6}", otp) or mfa.method(db, user, otp) != "totp":
        raise HTTPException(422, "Введите свежий шестизначный код из приложения-аутентификатора.")


def set_mfa_policy(user, required, password, otp, address):
    consume_attempt(user["username"], address, "mfa-settings:")
    with connect() as db:
        if mfa.required(db, lock="update") == required:
            return
        reconfirm_mfa(db, user, password, otp, server_admin=True)
        write_mfa_policy(db, user["id"], required)


def write_mfa_policy(db, actor, required):
    db.execute("UPDATE administrator_mfa_policy SET required = %s WHERE singleton", (required,))
    if required:
        db.execute(f"""
            DELETE FROM sessions s USING users u
            WHERE s.user_id = u.id AND s.mfa_state = 'password'
              AND NOT u.must_change_password AND {mfa.ADMINISTRATOR}
        """)
    record_event(db, actor, "mfa_policy_required" if required else "mfa_policy_optional")


def check_initial_mfa(db, user, password):
    if mfa.required(db, lock="update") or user["mfa_state"] != "password":
        raise HTTPException(409, "Состояние MFA изменилось. Откройте настройки заново.")
    account = db.execute("""
        SELECT u.password_hash, EXISTS (SELECT 1 FROM account_mfa a WHERE a.user_id = u.id) AS has_mfa
        FROM users u WHERE u.id = %s AND u.server_admin AND u.disabled_at IS NULL
          AND NOT u.must_change_password FOR UPDATE OF u
    """, (user["id"],)).fetchone()
    if not account or account["has_mfa"]:
        raise HTTPException(403, "Завершите настройку MFA своей учётной записи и войдите с кодом.")
    if not verify_password(password, account["password_hash"]):
        raise HTTPException(401, "Текущий пароль неверен.")


def prepare_initial_mfa(user, password, address):
    consume_attempt(user["username"], address, "enrollment:")
    with connect() as db:
        check_initial_mfa(db, user, password)
        return mfa.web_ticket(user)


def confirm_initial_mfa(user, password, otp, ticket, address):
    consume_attempt(user["username"], address, "enrollment:")
    with connect() as db:
        check_initial_mfa(db, user, password)
        secret = mfa.web_secret(user, ticket)
        if secret is None:
            raise HTTPException(409, "Срок настройки истёк. Создайте новый ключ подключения.")
        step = mfa.matching_step(secret, otp) if re.fullmatch(r"[0-9]{6}", otp) else None
        if step is None:
            raise HTTPException(422, "Код не подошёл. Введите текущий код из приложения.")
        updated = db.execute("""
            UPDATE sessions SET mfa_state = 'verified'
            WHERE user_id = %s AND csrf = %s AND mfa_state = 'password' AND expires_at > now()
              AND last_seen_at > now() - make_interval(mins => %s)
        """, (user["id"], user["csrf"], idle_minutes(db)))
        if updated.rowcount != 1:
            raise HTTPException(401, "Сеанс завершён. Войдите и начните настройку заново.")
        codes = mfa.recovery_codes()
        mfa.store_factor(db, user["id"], secret, mfa.load_key(needed=True), codes, step=step)
        record_event(db, user["id"], "mfa_activated")
        write_mfa_policy(db, user["id"], True)
        return codes


def disable_account_mfa(user, password, otp, address):
    consume_attempt(user["username"], address, "mfa-settings:")
    with connect() as db:
        required = mfa.required(db, lock="share")
        reconfirm_mfa(db, user, password, otp, policy_required=required)
        db.execute("DELETE FROM account_mfa WHERE user_id = %s", (user["id"],))
        db.execute("DELETE FROM sessions WHERE user_id = %s", (user["id"],))
        record_event(db, user["id"], "mfa_disabled")


def end_session(user_id, token=None):
    with connect() as db:
        if token is None:
            db.execute("SELECT id FROM users WHERE id = %s FOR UPDATE", (user_id,))
            db.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
            record_event(db, user_id, "sessions_revoked")
        else:
            db.execute("DELETE FROM sessions WHERE user_id = %s AND token_hash = %s",
                       (user_id, sha256(token.encode())))
            record_event(db, user_id, "logout")


def change_password(user, current, new, confirmation, address):
    try:
        validate_new_password(user["username"], new, confirmation)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if len(current) > PASSWORD_MAX:
        raise HTTPException(401, "Текущий пароль неверен.")
    if current == new:
        raise HTTPException(422, "Новый пароль должен отличаться от текущего.")
    consume_attempt(user["username"], address, "password:")
    with connect() as db:
        account = db.execute("""
            SELECT password_hash, must_change_password, server_admin
            FROM users WHERE id = %s AND disabled_at IS NULL FOR UPDATE
        """, (user["id"],)).fetchone()
        if not account or not verify_password(current, account["password_hash"]):
            raise HTTPException(401, "Текущий пароль неверен.")
        db.execute("UPDATE users SET password_hash = %s, must_change_password = false WHERE id = %s",
                   (make_password(new), user["id"]))
        db.execute("DELETE FROM sessions WHERE user_id = %s", (user["id"],))
        record_event(db, user["id"], "password_changed")
        if (os.getenv("AUDIT_INITIAL_CATALOG_REFRESH") == "1" and user["username"] == FIRST_ACCOUNT
                and current == FIRST_PASSWORD and account["must_change_password"] and account["server_admin"]):
            from . import server_jobs

            for source in ("bdu", "bda", "cve"):
                server_jobs.enqueue(db, source, user["id"])
            server_jobs.enqueue(db, "oval", user["id"], payload={"fstec": True})


def set_account_disabled(username, disabled):
    with connect() as db:
        account = db.execute("""
            UPDATE users SET disabled_at = CASE WHEN %s THEN COALESCE(disabled_at, now()) END
            WHERE username = %s RETURNING id
        """, (disabled, username)).fetchone()
        if not account:
            raise ValueError("Учётная запись не найдена.")
        if disabled:
            db.execute("DELETE FROM sessions WHERE user_id = %s", (account["id"],))
        record_event(db, account["id"], "account_disabled" if disabled else "account_enabled")


def managed_username(username):
    if not USERNAME.fullmatch(username):
        raise HTTPException(422, "Имя пользователя должно содержать от 2 до 64 латинских букв, цифр или символов . _ -")


def lock_user_administration(db, actor):
    db.execute("SELECT pg_advisory_xact_lock(80477114)")
    if not db.execute("""
        SELECT 1 FROM users WHERE id = %s AND server_admin AND disabled_at IS NULL AND NOT must_change_password
        FOR UPDATE
    """, (actor,)).fetchone():
        raise HTTPException(403, "Требуется администратор сервера.")


def create_project(db, name, owner_id, *, training=False):
    project = db.execute("INSERT INTO projects(name, training) VALUES (%s, %s) RETURNING id",
                         (name, training)).fetchone()["id"]
    db.execute("INSERT INTO memberships VALUES (%s, %s, 'administrator')", (project, owner_id))
    return project


def create_account(actor, username, password, confirmation, server_admin):
    managed_username(username)
    try:
        validate_new_password(username, password, confirmation)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        with connect() as db:
            lock_user_administration(db, actor)
            account = db.execute("""
                INSERT INTO users(username, password_hash, must_change_password, server_admin)
                VALUES (%s, %s, true, %s) RETURNING id
            """, (username, make_password(password), server_admin)).fetchone()
            record_event(db, account["id"], "account_created")
            record_event(db, actor, "account_created")
    except UniqueViolation as exc:
        raise HTTPException(409, "Это имя пользователя уже занято.") from exc


def edit_account(actor, target, username, server_admin, enabled):
    managed_username(username)
    try:
        with connect() as db:
            lock_user_administration(db, actor)
            account = db.execute("SELECT * FROM users WHERE id = %s FOR UPDATE", (target,)).fetchone()
            if not account:
                raise HTTPException(404, "Учётная запись не найдена.")
            if target == actor and (not server_admin or not enabled):
                raise HTTPException(422, "Свою учётную запись администратора нельзя заблокировать или понизить в правах.")
            db.execute("""
                UPDATE users SET username = %s, server_admin = %s,
                    disabled_at = CASE WHEN %s THEN NULL ELSE coalesce(disabled_at, now()) END WHERE id = %s
            """, (username, server_admin, enabled, target))
            if not enabled or account["server_admin"] != server_admin:
                db.execute("DELETE FROM sessions WHERE user_id = %s", (target,))
            record_event(db, target, "account_updated")
            if target != actor:
                record_event(db, actor, "account_updated")
    except UniqueViolation as exc:
        raise HTTPException(409, "Это имя пользователя уже занято.") from exc


def set_server_admin(username, enabled):
    with connect() as db:
        account = db.execute("UPDATE users SET server_admin = %s WHERE username = %s RETURNING id",
                             (enabled, username)).fetchone()
        if not account:
            raise ValueError("Учётная запись не найдена.")
        record_event(db, account["id"], "server_admin_granted" if enabled else "server_admin_revoked")


def security_events(limit):
    if not 1 <= limit <= 200:
        raise ValueError("Укажите количество событий от 1 до 200.")
    with connect() as db:
        return db.execute("""
            SELECT e.event, e.created_at, u.username FROM audit_events AS e
            LEFT JOIN users AS u ON u.id = e.user_id
            WHERE e.project_id IS NULL AND e.event = ANY(%s)
            ORDER BY e.created_at DESC, e.id DESC LIMIT %s
        """, (list(ACCOUNT_EVENTS), limit)).fetchall()


def csrf_check(user, value):
    if not value or not TOKEN.fullmatch(value) or not hmac.compare_digest(user["csrf"], value):
        raise HTTPException(403, "Неверный CSRF-токен")


def access(db, user, project_id, allowed=ROLES):
    role = db.execute("""
        SELECT coalesce(m.role, 'observer') AS role FROM users u JOIN projects p ON p.id = %s
        LEFT JOIN memberships m ON m.project_id = p.id AND m.user_id = u.id
        WHERE u.id = %s AND u.disabled_at IS NULL AND NOT u.must_change_password AND (m.user_id IS NOT NULL OR %s)
    """, (project_id, user["id"], shared_projects())).fetchone()
    if not role:
        raise HTTPException(404, "Проект не найден")
    if role["role"] not in allowed:
        raise HTTPException(403, "Недостаточно прав")
    return role["role"]


def shared_projects():
    return os.getenv("AUDIT_SHARED_PROJECTS", "0") == "1"
