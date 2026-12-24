"""Аутентифицированное шифрование содержимого снимков управляемой инвентаризации."""

import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb

from .db import connect
from .model import canonical, sha256
from .sources.base import CatalogError

MARKER = "_at_rest"
SCHEME = "aes-256-gcm-v1"
KEY_SETTING = "AUDIT_INVENTORY_ENCRYPTION_KEY_FILE"
REQUIRED_SETTING = "AUDIT_INVENTORY_ENCRYPTION_REQUIRED"


def encryption_required():
    setting = os.getenv(REQUIRED_SETTING, "0")
    if setting not in ("0", "1"):
        raise CatalogError(f"Укажите 0 или 1 для {REQUIRED_SETTING}.")
    return setting == "1"


def load_key(*, required=False):
    required = encryption_required() or required
    name = os.getenv(KEY_SETTING)
    if not name:
        if required:
            raise CatalogError("Настройте серверный файл ключа шифрования снимков.")
        return None
    path = Path(name)
    try:
        if not path.is_absolute():
            raise ValueError("Relative key path")
        with path.open("rb") as stream:
            key = stream.read(33)
        if len(key) != 32:
            raise ValueError("AES-256 key size")
    except (OSError, ValueError) as exc:
        raise CatalogError("Файл ключа шифрования снимков недоступен или неверен.") from exc
    return key


def create_key(path):
    def create_private(name, flags):
        return os.open(name, flags, 0o600)

    with open(path, "xb", opener=create_private) as stream:
        stream.write(AESGCM.generate_key(bit_length=256))


def associated_data(row):
    return canonical([SCHEME, str(row["project_id"]), str(row["operation_id"]),
                      str(row["asset"]), row["sha256"]])


def seal(row, key):
    report = row["report"]
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, canonical(report), associated_data(row))
    envelope = {MARKER: SCHEME, "nonce": base64.b64encode(nonce).decode("ascii"),
                "data": base64.b64encode(ciphertext).decode("ascii")}
    if isinstance(report.get("role"), str):
        envelope["role"] = report["role"]
    return envelope


def open_snapshot(row):
    report = row["report"]
    if not isinstance(report, dict):
        raise CatalogError("Формат сохранённого снимка не поддерживается.")
    if MARKER in report:
        if report[MARKER] != SCHEME:
            raise CatalogError("Версия шифрования снимка не поддерживается.")
        key = load_key(required=True)
        try:
            data = AESGCM(key).decrypt(base64.b64decode(report["nonce"], validate=True),
                                       base64.b64decode(report["data"], validate=True), associated_data(row))
            report = json.loads(data)
        except (InvalidTag, KeyError, TypeError, ValueError) as exc:
            raise CatalogError("Не удалось проверить или расшифровать снимок.") from exc
    elif encryption_required():
        raise CatalogError("Снимок требует переноса в зашифрованное хранилище.")
    return verified_content(row, report)


def verified_content(row, report):
    if not isinstance(report, dict) or sha256(canonical(report)) != row["sha256"]:
        raise CatalogError("Контрольная сумма сохранённого снимка не совпала.")
    return {**row, "report": report}


def protect_existing():
    key = load_key(required=True)
    protected = 0
    while True:
        with connect() as db:
            rows = db.execute("""
                SELECT id, project_id, operation_id, host(asset) AS asset, report, sha256
                FROM managed_inventory_snapshots
                WHERE NOT (report ? %s) ORDER BY id LIMIT 10 FOR UPDATE
            """, (MARKER,)).fetchall()
            if not rows:
                return protected
            for row in rows:
                verified = verified_content(row, row["report"])
                db.execute("UPDATE managed_inventory_snapshots SET report = %s WHERE id = %s",
                           (Jsonb(seal(verified, key)), row["id"]))
            protected += len(rows)
