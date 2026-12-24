"""Публикует проверенный ежедневный снимок CVE Project, не буферизуя его записи в ОЗУ."""

import logging
import os
import re
import shutil
import sys
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import contextmanager
from hashlib import file_digest
from itertools import batched, chain, islice
from pathlib import Path, PurePosixPath
from tempfile import TemporaryFile
from zipfile import BadZipFile, ZipFile

from psycopg import Error
from psycopg.types.json import Jsonb

from . import catalog
from .db import connect
from .model import canonical, sha256
from .sources import cve
from .sources.archives import zip_entries
from .sources.base import CatalogError


ENTRY = re.compile(r"(?:cves/)?(\d{4})/\d+x{3}/(CVE-\d{4}-\d{4,})\.json")
MAX_RECORD = 4 * 1024**2
MAX_EXPANDED = 8 * 1024**3
MAX_ENTRIES = 700_000
METADATA = {"deltaLog.json", "delta.json"}
LOG = logging.getLogger(__name__)


@contextmanager
def daily_archive(path):
    with ZipFile(path) as outer:
        entries = zip_entries(outer, max_bytes=MAX_EXPANDED, max_entries=MAX_ENTRIES, directories=True)
        nested = entries.get("cves.zip")
        if nested is None:
            yield outer, entries
            return
        if entries.keys() - {"cves.zip"} - METADATA or not 0 < nested.file_size <= cve.MAX_BASELINE:
            raise CatalogError("Некорректный вложенный архив CVE.")
        with outer.open(nested) as source, TemporaryFile(dir=path.parent) as expanded:
            shutil.copyfileobj(source, expanded, length=1024**2)
            with ZipFile(expanded) as inner:
                yield inner, zip_entries(inner, max_bytes=MAX_EXPANDED, max_entries=MAX_ENTRIES, directories=True)


def normalize_batch(batch):
    facts = []
    for name, external_id, data in batch:
        try:
            record, = cve.parse(data)
        except CatalogError as exc:
            raise CatalogError(f"{external_id}: {exc}") from exc
        if record.external_id != external_id:
            raise CatalogError("Идентификатор CVE расходится с именем файла.")
        content = canonical(record.data)
        facts.append((record.kind, content.decode("utf-8"), sha256(content), sha256(data)))
    return facts


def processed_batches(archive, members):
    batches = ([(name, identifier, archive.read(item)) for name, item, identifier in batch]
               for batch in batched(members, 200))
    main = getattr(sys.modules["__main__"], "__file__", None)
    try:
        workers = int(os.getenv("AUDIT_CVE_IMPORT_WORKERS", min(4, os.cpu_count() or 1)))
    except ValueError as exc:
        raise CatalogError("AUDIT_CVE_IMPORT_WORKERS должен быть от 1 до 8.") from exc
    if not 1 <= workers <= 8:
        raise CatalogError("AUDIT_CVE_IMPORT_WORKERS должен быть от 1 до 8.")
    if workers == 1 or len(members) < 10_000 or not main or main.startswith("<"):
        for batch in batches:
            yield batch, normalize_batch(batch)
        return

    pending = deque((batch, None) for batch in islice(batches, workers))
    try:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            while pending:
                for index, (batch, job) in enumerate(pending):
                    if job is None:
                        pending[index] = (batch, pool.submit(normalize_batch, batch))
                batch, job = pending[0]
                facts = job.result()
                pending.popleft()
                yield batch, facts
                next_batch = next(batches, None)
                if next_batch is not None:
                    pending.append((next_batch, None))
    except BrokenProcessPool:
        LOG.warning("CVE normalization worker stopped. Continuing in the import process.")
        # Повторно обрабатывать только пакеты, которые ещё не переданы издателю.
        for batch in chain((batch for batch, _ in pending), batches):
            yield batch, normalize_batch(batch)


def copy_batch(db, entries, facts, revision, url):
    with db.cursor() as cur:
        with cur.copy("COPY catalog_documents FROM STDIN") as copy:
            for (name, _, data), (_, _, _, original_hash) in zip(entries, facts, strict=True):
                copy.write_row((revision, name, url, data, original_hash))
        with cur.copy("COPY catalog_records FROM STDIN") as copy:
            for (name, external_id, _), (kind, content, digest, _) in zip(entries, facts, strict=True):
                copy.write_row((revision, external_id, kind, content, name, digest))


def publish(db, path, asset):
    if path.stat().st_size != asset["size"] or path.stat().st_size > cve.MAX_BASELINE:
        raise CatalogError("Размер ежедневного архива CVE расходится с выпуском.")
    with path.open("rb") as data:
        if file_digest(data, "sha256").hexdigest() != asset["sha256"]:
            raise CatalogError("Хеш ежедневного архива CVE расходится с выпуском.")
    db.execute("SET LOCAL statement_timeout = '15min'")
    previous = db.execute("""
        SELECT s.active_revision AS id, r.manifest FROM catalog_sources s
        LEFT JOIN catalog_revisions r ON s.active_revision = r.id WHERE s.name = 'cve'
    """).fetchone()
    if previous["manifest"] is not None and previous["manifest"].get("date", "") > asset["date"]:
        raise CatalogError("Ежедневный архив старше активной базы CVE.")
    existing = db.execute("""
        SELECT id, record_count FROM catalog_revisions WHERE source = 'cve' AND content_sha256 = %s
    """, (asset["sha256"],)).fetchone()
    if existing:
        if previous["id"] is None or previous["id"] == existing["id"]:
            catalog.activate(db, "cve", existing["id"])
        else:
            db.execute("UPDATE catalog_sources SET last_error = NULL WHERE name = 'cve'")
        return {"revision": str(existing["id"]), "records": existing["record_count"], "duplicate": True,
                "coverage": "complete", "activated": previous["id"] in (None, existing["id"])}
    try:
        with daily_archive(path) as (archive, entries):
            members = []
            for name, item in entries.items():
                match = ENTRY.fullmatch(name)
                if match is None:
                    if PurePosixPath(name).name in METADATA:
                        continue
                    raise CatalogError("Неизвестный файл в ежедневном архиве CVE.")
                year, record_id = match.groups()
                if not 0 < item.file_size <= MAX_RECORD or not record_id.startswith(f"CVE-{year}-"):
                    raise CatalogError("Некорректный файл записи в архиве CVE.")
                members.append((name, item, record_id))
            if not members:
                raise CatalogError("Ежедневный архив CVE пуст.")
            revision = db.execute("""
                INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage, manifest, record_count)
                VALUES ('cve', %s, %s, 'complete', %s, %s) RETURNING id
            """, (asset["sha256"], f"daily:{asset['date']}", Jsonb({"kind": "daily-cve", **asset}),
                  len(members))).fetchone()["id"]
            processed = 0
            for batch, facts in processed_batches(archive, members):
                copy_batch(db, batch, facts, revision, asset["url"])
                processed += len(batch)
                if processed % 50_000 == 0:
                    LOG.info("CVE %s: %d of %d records checked and written", asset["date"], processed, len(members))
            changes = catalog.delta(db, revision, previous["id"], "complete", len(members))
            catalog.activate(db, "cve", revision)
            return {"revision": str(revision), "records": len(members), "coverage": "complete", **changes}
    except (BadZipFile, EOFError, ValueError, RuntimeError, NotImplementedError) as exc:
        if isinstance(exc, CatalogError):
            raise
        raise CatalogError("Ежедневный архив CVE повреждён.") from exc


def update(directory, *, mirrored=None):
    with connect(autocommit=True) as db:
        if not db.execute("SELECT pg_try_advisory_lock(80477103, %s) AS held",
                          (catalog.SOURCES.index("cve"),)).fetchone()["held"]:
            raise CatalogError("База CVE уже обновляется.")
        db.execute("UPDATE catalog_sources SET last_attempt = clock_timestamp() WHERE name = 'cve'")
        try:
            if mirrored is None:
                asset = catalog.download_base("cve", directory)
                path = Path(asset["path"])
            else:
                path, asset = mirrored
            with db.transaction():
                return publish(db, path, {key: asset[key] for key in
                               ("date", "asset", "url", "size", "sha256")})
        except (CatalogError, OSError, Error) as exc:
            detail = str(exc) if isinstance(exc, CatalogError) else "Не удалось сохранить редакцию CVE."
            db.execute("UPDATE catalog_sources SET last_error = %s WHERE name = 'cve'", (detail[:240],))
            raise CatalogError(detail) from exc
