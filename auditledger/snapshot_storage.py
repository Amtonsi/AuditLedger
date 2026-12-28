"""Аутентифицированное шифрование содержимого снимков управляемой инвентаризации."""

import base64
import os
from pathlib import Path
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb
from pydantic_core import to_json

from .db import connect
from .model import canonical, sha256
from .sources.base import CatalogError, json_document

MARKER = "_at_rest"
SCHEME = "aes-256-gcm-v1"
ENCODING = "zlib-v1"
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


def validate_report(report):
    """Only storage envelopes own the top-level marker. Leave nested user values untouched."""
    if not isinstance(report, dict) or MARKER in report:
        raise CatalogError("Ожидается объект снимка без служебного поля _at_rest в корне.")


def seal(row, key):
    report = row["report"]
    validate_report(report)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, canonical(report), associated_data(row))
    envelope = {MARKER: SCHEME, "nonce": base64.b64encode(nonce).decode("ascii"),
                "data": base64.b64encode(ciphertext).decode("ascii")}
    if isinstance(report.get("role"), str):
        envelope["role"] = report["role"]
    return envelope


def _decode_string(text):
    if not isinstance(text, str) or not text:
        raise ValueError("Expected a non-empty encoded string")
    return base64.b64decode(text, validate=True)


def _open_envelope(row, key):
    envelope = row["report"]
    nonce = _decode_string(envelope["nonce"])
    if len(nonce) != 12:
        raise ValueError("Invalid snapshot metadata")
    parts = envelope["data"]
    if "encoding" not in envelope:
        # The previous storage format contains one string and no compression.
        encoded = _decode_string(parts)
    elif envelope["encoding"] == ENCODING and isinstance(parts, list) and parts:
        # The native writer stores independently encoded slices of one message.
        encoded = bytearray()
        for part in parts:
            encoded.extend(_decode_string(part))
    else:
        raise ValueError("Unsupported snapshot format")
    data = AESGCM(key).decrypt(nonce, encoded, associated_data(row))
    del encoded
    if "encoding" in envelope:
        # Unpack only after authentication. Accept exactly one complete stream.
        stream = zlib.decompressobj()
        data = stream.decompress(data)
        if not stream.eof or stream.unused_data or stream.unconsumed_tail:
            raise ValueError("Invalid compressed snapshot")
    return data


def _compact_content(row, data):
    # The native writer hashes exactly the JSON bytes it then compresses.
    # Verify those bytes before any parser can round or reformat a number.
    if sha256(data) != row["sha256"]:
        raise CatalogError("Контрольная сумма сохранённого снимка не совпала.")
    report = json_document(data)
    if not isinstance(report, dict):
        raise CatalogError("Формат сохранённого снимка не поддерживается.")
    normalized = canonical(report)
    if normalized != data:
        # Both writers sort names and escape non-ASCII. Rust can spell 1e-06
        # as 1e-6, and the native string encoder also escapes U+007F.
        # Demand a byte-for-byte round trip, never a numeric tolerance.
        native = to_json(json_document(normalized), ensure_ascii=True).replace(b"\x7f", br"\u007f")
        if native != data:
            raise CatalogError("Не удалось прочитать снимок без потери данных.")
    return {**row, "report": report}


def open_snapshot(row):
    report = row["report"]
    if not isinstance(report, dict):
        raise CatalogError("Формат сохранённого снимка не поддерживается.")
    if MARKER in report:
        if report[MARKER] != SCHEME:
            raise CatalogError("Версия шифрования снимка не поддерживается.")
        key = load_key(required=True)
        try:
            data = _open_envelope(row, key)
        except (InvalidTag, KeyError, TypeError, ValueError, zlib.error) as exc:
            raise CatalogError("Не удалось проверить или расшифровать снимок.") from exc
        if "encoding" in report:
            return _compact_content(row, data)
        report = json_document(data)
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
