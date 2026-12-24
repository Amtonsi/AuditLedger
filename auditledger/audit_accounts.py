"""Пароли в рамках проекта для предварительно утверждённых профилей Windows WinRM."""

import hmac
import os
import re
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import snapshot_storage
from .db import connect
from .sources.base import CatalogError


def listing(db, project):
    entries = db.execute("""
        SELECT id, label, username, revision FROM audit_accounts WHERE project_id = %s ORDER BY label, id
    """, (project,)).fetchall()
    return {str(row["id"]): row for row in entries}


def cipher():
    key = snapshot_storage.load_key(required=True)
    return AESGCM(hmac.digest(key, b"auditledger-audit-account-v1", "sha256"))


def binding(project, account):
    return f"auditledger-audit-account-v1:{project}:{account}".encode("ascii")


def compatible(profile, account):
    return bool(profile and profile.windows and profile.windows.transport == "winrm"
                and profile.windows.username.casefold() == account["username"].casefold())


def save(db, project, account, label, username, password):
    if (not label or any(ord(char) < 32 or ord(char) == 127 for char in label)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@\\-]{0,79}", username)):
        raise CatalogError("Укажите понятное название и корректный логин учётной записи.")
    if (not account and not password) or (password and any(char in password for char in "\r\n\0")):
        raise CatalogError("Введите пароль учётной записи в одну строку.")
    key, revision = account or uuid4(), uuid4()
    encrypted = None
    if password:
        nonce = os.urandom(12)
        encrypted = nonce + cipher().encrypt(nonce, password.encode("utf-8"), binding(project, key))
    if account:
        saved = db.execute("""
            UPDATE audit_accounts SET label = %s, username = %s,
                encrypted_password = coalesce(%s, encrypted_password), revision = %s
            WHERE project_id = %s AND id = %s
        """, (label, username, encrypted, revision, project, key))
        if not saved.rowcount:
            raise CatalogError("Учётная запись не найдена.")
    elif len(listing(db, project)) < 32:
        db.execute("INSERT INTO audit_accounts VALUES (%s, %s, %s, %s, %s, %s)",
                   (key, project, label, username, encrypted, revision))
    else:
        raise CatalogError("В проекте можно сохранить до 32 учётных записей аудита.")


def password(project, account, revision):
    with connect() as db:
        row = db.execute("""
            SELECT encrypted_password FROM audit_accounts WHERE project_id = %s AND id = %s AND revision = %s
        """, (project, account, revision)).fetchone()
    if not row:
        raise CatalogError("Учётная запись изменилась. Запустите задание заново.")
    secret = bytes(row["encrypted_password"])
    try:
        return cipher().decrypt(secret[:12], secret[12:], binding(project, account)).decode("utf-8")
    except (InvalidTag, ValueError) as exc:
        raise CatalogError("Не удалось проверить учётные данные аудита.") from exc
