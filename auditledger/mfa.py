"""Регистрация локального администратора, проверка TOTP и одноразовые коды восстановления."""

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException

from .db import connect
from .sources.base import CatalogError


ADMINISTRATOR = """(u.server_admin OR EXISTS (
    SELECT 1 FROM memberships m WHERE m.user_id = u.id AND m.role = 'administrator'
))"""
MFA_PATHS = {"/", "/welcome", "/account/mfa", "/logout", "/session/activity"}
ENROLLMENT_MINUTES = 30
WEB_ENROLLMENT_SECONDS = 600
PENDING_SECONDS = 300


def default_required():
    value = os.getenv("AUDIT_ADMIN_MFA_REQUIRED", "0")
    if value not in ("0", "1"):
        raise CatalogError("Укажите 0 или 1 для AUDIT_ADMIN_MFA_REQUIRED.")
    return value == "1"


def required(db, *, lock=None):
    query = "SELECT required FROM administrator_mfa_policy WHERE singleton"
    if lock == "update":
        query += " FOR UPDATE"
    elif lock == "share":
        query += " FOR SHARE"
    stored = db.execute(query).fetchone()["required"]
    return default_required() if stored is None else stored


def load_key(*, needed=False):
    name = os.getenv("AUDIT_MFA_KEY_FILE")
    if not name and not needed:
        return None
    path = Path(name or "")
    try:
        if not path.is_absolute():
            raise ValueError("Relative MFA key path")
        with path.open("rb") as stream:
            key = stream.read(33)
        if len(key) != 32:
            raise ValueError("Invalid MFA key size")
    except (OSError, ValueError) as exc:
        raise CatalogError("Настройте доступный отдельный 32-байтный ключ AUDIT_MFA_KEY_FILE.") from exc
    return key


def associated_data(user_id):
    return f"auditledger-totp-v1:{user_id}".encode("ascii")


def totp(secret, step):
    digest = hmac.digest(secret, step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    truncated = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{truncated % 1000000:06d}"


def recovery_hash(token):
    return hashlib.sha256(b"auditledger-recovery-v1\0" + token.encode("ascii")).hexdigest()


def matching_step(secret, code, last_step=-1):
    now = int(time.time()) // 30
    return next((step for step in (now, now - 1)
                 if step > last_step and hmac.compare_digest(totp(secret, step), code)), None)


def web_ticket(user):
    secret = secrets.token_bytes(20)
    nonce = secrets.token_bytes(12)
    expires = int(time.time()) + WEB_ENROLLMENT_SECONDS
    scope = b"auditledger-web-enrollment-v1:" + associated_data(user["id"]) + user["csrf"].encode("ascii")
    sealed = AESGCM(load_key(needed=True)).encrypt(nonce, expires.to_bytes(8, "big") + secret, scope)
    return base64.b32encode(secret).decode("ascii"), base64.urlsafe_b64encode(nonce + sealed).decode("ascii")


def web_secret(user, ticket):
    if not re.fullmatch(r"[A-Za-z0-9_-]{75}=", ticket):
        return None
    scope = b"auditledger-web-enrollment-v1:" + associated_data(user["id"]) + user["csrf"].encode("ascii")
    raw = base64.urlsafe_b64decode(ticket)
    try:
        value = AESGCM(load_key(needed=True)).decrypt(raw[:12], raw[12:], scope)
    except InvalidTag:
        return None
    return value[8:] if int.from_bytes(value[:8], "big") > int(time.time()) else None


def recovery_codes():
    return [secrets.token_hex(16) for _ in range(8)]


def store_factor(db, user_id, secret, key, codes, *, step=None):
    nonce = secrets.token_bytes(12)
    ciphertext = nonce + AESGCM(key).encrypt(nonce, secret, associated_data(user_id))
    db.execute("""INSERT INTO account_mfa(user_id, secret, pending_until, recovery_hashes, activated_at, last_step)
                  VALUES (%s, %s, now() + make_interval(mins => %s), %s,
                          CASE WHEN %s THEN now() END, %s)
                  ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret,
                   pending_until = excluded.pending_until, recovery_hashes = excluded.recovery_hashes,
                   activated_at = excluded.activated_at, last_step = excluded.last_step""",
               (user_id, ciphertext, ENROLLMENT_MINUTES, [recovery_hash(code) for code in codes],
                step is not None, step if step is not None else -1))


def method(db, user, code, *, enrollment=False):
    """Принимает один действительный временной шаг TOTP или один код восстановления, удерживая блокировку учётной записи."""
    row = db.execute("""SELECT *, pending_until > now() AS pending
                       FROM account_mfa WHERE user_id = %s FOR UPDATE""", (user["id"],)).fetchone()
    if not row:
        return None
    if enrollment and (row["activated_at"] or not row["pending"]):
        return None
    if not enrollment and not row["activated_at"]:
        return None
    try:
        cipher = AESGCM(load_key(needed=True))
        secret = cipher.decrypt(bytes(row["secret"][:12]), bytes(row["secret"][12:]), associated_data(user["id"]))
    except (CatalogError, InvalidTag) as exc:
        raise HTTPException(503, "Хранилище второго фактора недоступно.") from exc
    code = code.strip()
    if re.fullmatch(r"[0-9]{6}", code):
        step = matching_step(secret, code, row["last_step"])
        if step is not None:
            db.execute("""UPDATE account_mfa SET last_step = %s,
                          activated_at = coalesce(activated_at, now()) WHERE user_id = %s""",
                       (step, user["id"]))
            return "totp"
    elif not enrollment and re.fullmatch(r"[A-Fa-f0-9]{32}", code):
        fingerprint = recovery_hash(code.lower())
        if fingerprint in row["recovery_hashes"]:
            db.execute("UPDATE account_mfa SET recovery_hashes = array_remove(recovery_hashes, %s) WHERE user_id = %s",
                       (fingerprint, user["id"]))
            return "recovery"
    return None


def prepare(username, output, *, replace=False):
    key = load_key(needed=True)
    if not output.is_absolute():
        raise ValueError("Укажите абсолютный путь к новому файлу в закрытом каталоге.")
    secret = secrets.token_bytes(20)
    codes = recovery_codes()
    with connect() as db:
        user = db.execute("SELECT id FROM users WHERE username = %s AND disabled_at IS NULL FOR UPDATE",
                          (username,)).fetchone()
        if not user:
            raise ValueError("Активная учётная запись не найдена.")
        existing = db.execute("SELECT activated_at FROM account_mfa WHERE user_id = %s", (user["id"],)).fetchone()
        if existing and existing["activated_at"] and not replace:
            raise ValueError("MFA уже действует. Для подтверждённой замены используйте --replace.")
        store_factor(db, user["id"], secret, key, codes)
        db.execute("DELETE FROM sessions WHERE user_id = %s", (user["id"],))
        db.execute("INSERT INTO audit_events(user_id, event) VALUES (%s, 'mfa_prepared')", (user["id"],))
        # Не допускать попадания секретного начального значения и данных восстановления в аргументы процесса, журналы и HTTP-ответы.
        def private_file(name, flags):
            return os.open(name, flags, 0o600)

        with open(output, "x", encoding="utf-8", opener=private_file) as stream:
            stream.write(f"AuditLedger · {username}\nTOTP · SHA-1 · 6 digits · 30 seconds\n")
            stream.write(f"Secret: {base64.b32encode(secret).decode('ascii')}\n")
            stream.write("Recovery codes:\n" + "\n".join(codes) + "\n")


def activate(user, code):
    with connect() as db:
        locked = db.execute("""SELECT id FROM users WHERE id = %s AND disabled_at IS NULL
                               AND NOT must_change_password FOR UPDATE""", (user["id"],)).fetchone()
        if locked and method(db, user, code, enrollment=True):
            db.execute("DELETE FROM sessions WHERE user_id = %s", (user["id"],))
            db.execute("INSERT INTO audit_events(user_id, event) VALUES (%s, 'mfa_activated')", (user["id"],))
            return True
        return False
