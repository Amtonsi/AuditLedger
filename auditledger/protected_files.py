"""Отчёты с шифрованием для получателя и потоковые резервные копии PostgreSQL с использованием age."""

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from fastapi import HTTPException, Response

from .db import connect
from .sources.base import CatalogError


EXPORT_SETTING = "AUDIT_EXPORT_RECIPIENTS_FILE"
EXPORT_REQUIRED = "AUDIT_EXPORT_ENCRYPTION_REQUIRED"
BACKUP_SETTING = "AUDIT_BACKUP_RECIPIENTS_FILE"
RECIPIENT = re.compile(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}")


def age_binary():
    path = Path(os.getenv("AUDIT_AGE_BINARY", ""))
    if not path.is_absolute() or not path.is_file():
        raise CatalogError("AUDIT_AGE_BINARY должен указывать на установленный исполняемый файл age.")
    return str(path)


def encryption_command(setting):
    path = Path(os.getenv(setting, ""))
    try:
        if not path.is_absolute():
            raise ValueError("Relative recipients path")
        with path.open("rb") as stream:
            raw = stream.read(8193)
        if len(raw) > 8192:
            raise ValueError("Recipients file size")
        recipients = [line for line in raw.decode("ascii").splitlines() if line and not line.startswith("#")]
        if not 1 <= len(recipients) <= 16 or any(not RECIPIENT.fullmatch(recipient) for recipient in recipients):
            raise ValueError("Invalid native age recipients")
    except (OSError, ValueError) as exc:
        raise CatalogError(f"Укажите доступный файл открытых ключей age в {setting}.") from exc
    return [age_binary(), "--encrypt", *(item for recipient in recipients for item in ("-r", recipient))]


def export_command():
    required = os.getenv(EXPORT_REQUIRED, "0")
    if required not in ("0", "1"):
        raise CatalogError("Укажите 0 или 1 для AUDIT_EXPORT_ENCRYPTION_REQUIRED.")
    return encryption_command(EXPORT_SETTING) if required == "1" or os.getenv(EXPORT_SETTING) else None


def tool_environment():
    return {key: value for key, value in os.environ.items() if not key.upper().startswith(("PG", "AUDIT_"))}


def prepare_export(data, mime, name, *, force=False):
    try:
        command = encryption_command(EXPORT_SETTING) if force else export_command()
        if command:
            if isinstance(data, str):
                data = data.encode("utf-8")
            encrypted = subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       timeout=90, check=True, env=tool_environment())
            if not encrypted.stdout.startswith(b"age-encryption.org/v1\n"):
                raise CatalogError("Неподдерживаемый результат шифрования отчёта.")
            data, mime, name = encrypted.stdout, "application/octet-stream", name + ".age"
    except (OSError, subprocess.SubprocessError, CatalogError) as exc:
        raise HTTPException(503, "Зашифрованный отчёт недоступен. Проверьте age и ключи получателей.") from exc
    return data, mime, name


def download(data, mime, name):
    data, mime, name = prepare_export(data, mime, name)
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


def report_encryption_available():
    return bool(os.getenv(EXPORT_SETTING))


def report_encryption_required():
    return os.getenv(EXPORT_REQUIRED) == "1"


def download_report(request, data, mime, name, *, encrypted=False):
    from .auth import local_setup

    if mime == "application/pdf" and (not isinstance(data, bytes) or not data.startswith(b"%PDF-")):
        raise HTTPException(503, "Сервер не сформировал корректный PDF.")
    if encrypted or os.getenv(EXPORT_REQUIRED, "0") != "0":
        data, mime, name = prepare_export(data, mime, name, force=encrypted)
    elif request.url.scheme != "https" and not local_setup(request):
        raise HTTPException(403, "Для скачивания отчёта откройте AuditLedger по HTTPS или напрямую на сервере.")
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


def postgres_environment(*, empty=False):
    with connect() as db:
        if empty and db.execute("""SELECT 1 FROM pg_class AS c
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' LIMIT 1""").fetchone():
            raise CatalogError("Для восстановления укажите отдельную пустую PostgreSQL БД.")
        options = db.info.get_parameters()
        password = db.info.password
    setting = tool_environment()
    names = ("host", "hostaddr", "port", "dbname", "user", "sslmode", "sslrootcert", "sslcert", "sslkey", "channel_binding")
    for name in names:
        if name in options:
            setting["PGDATABASE" if name == "dbname" else "PG" + name.replace("_", "").upper()] = options[name]
    if password:
        setting["PGPASSWORD"] = password
    return setting


def postgres_binary(name, directory):
    suffix = ".exe" if os.name == "nt" else ""
    if directory is None:
        result = shutil.which(name + suffix)
    else:
        path = directory / (name + suffix)
        result = str(path) if directory.is_absolute() and path.is_file() else None
    if not result:
        raise CatalogError(f"Подготовьте PostgreSQL CLI {name} и укажите абсолютный каталог --pg-bin.")
    return result


def run_pipe(producer, consumer, *, source=None, target=None, producer_env=None, consumer_env=None):
    with subprocess.Popen(producer, stdin=source if source is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=producer_env) as first:
        try:
            with subprocess.Popen(consumer, stdin=first.stdout, stdout=target, stderr=subprocess.DEVNULL,
                                  env=consumer_env) as second:
                first.stdout.close()
                second_code = second.wait()
            first_code = first.wait()
        finally:
            if first.poll() is None:
                first.kill()
        if first_code or second_code:
            raise CatalogError("Операция PostgreSQL/age завершилась ошибкой.")


def backup(path, *, pg_bin=None):
    if not path.is_absolute() or path.suffix != ".age" or path.exists():
        raise CatalogError("Укажите новый абсолютный путь к резервной копии с расширением .age.")
    command = encryption_command(BACKUP_SETTING)
    pg_dump = postgres_binary("pg_dump", pg_bin)
    env = postgres_environment()
    fd, name = tempfile.mkstemp(prefix=".backup-", suffix=".age", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            run_pipe([pg_dump, "--format=custom", "--no-password", "--lock-wait-timeout=10s"], command,
                     target=stream, producer_env=env, consumer_env=tool_environment())
            stream.flush()
            os.fsync(stream.fileno())
        os.link(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def restore(path, identity, *, pg_bin=None):
    if not identity.is_absolute() or not identity.is_file():
        raise CatalogError("Укажите абсолютный путь к закрытому ключу получателя резервной копии.")
    pg_restore = postgres_binary("pg_restore", pg_bin)
    command = [age_binary(), "--decrypt", "-i", str(identity)]
    env = postgres_environment(empty=True)
    # Во временное хранилище помещается только шифртекст. Проверять весь поток перед открытием транзакции восстановления.
    with path.open("rb") as source, tempfile.TemporaryFile() as staged:
        shutil.copyfileobj(source, staged)
        staged.seek(0)
        checked = subprocess.run(command, stdin=staged, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, env=tool_environment())
        if checked.returncode:
            raise CatalogError("Копия повреждена или не подходит ключ получателя.")
        staged.seek(0)
        run_pipe(command, [pg_restore, "--exit-on-error", "--no-owner", "--no-privileges",
                           "--single-transaction", "--no-password", "-d", env["PGDATABASE"]],
                 source=staged, producer_env=tool_environment(), consumer_env=env)
