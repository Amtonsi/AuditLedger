import io
import os
import ssl
import subprocess
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

import httpx
import truststore
from psycopg.types.json import Jsonb
from pydantic import ValidationError

from .db import connect
from .model import canonical, sha256
from .sources import bda, bdu, cve, nvd, signatures
from .sources.archives import MAX_ARCHIVE, safe_path, zip_entries
from .sources.base import CatalogError, json_document


SOURCES = ("bdu", "bda", "cve", *nvd.FEEDS)
PUBLIC_BASES = ("bdu", "bda", "cve")
MAX_FILES = 200
MAX_MANIFEST = 256 * 1024
RECORD_BATCH = 250


def official_urls(source):
    if source == "bdu":
        return {"bdu.zip": bdu.URL}
    if source == "bda":
        return bda.CARDS
    if source == "cve":
        return cve.SAMPLE_URLS
    path = nvd.FEEDS[source][0]
    return {"page.json": f"{nvd.BASE}/{path}/2.0?resultsPerPage=1"}


def wait_before_retry(response, attempt):
    import random

    header = response.headers.get("Retry-After", "") if response is not None else ""
    delay = 0.5 * 2**attempt + random.uniform(0, 0.2)
    if header:
        try:
            requested = (float(header) if header.isdigit() else
                         (parsedate_to_datetime(header) - datetime.now(timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            requested = 0
        delay = max(delay, requested)
    if delay > 30:
        raise CatalogError("Retry-After exceeds this operation's 30-second retry limit")
    time.sleep(delay)


def retrieve(client, url, headers=None):
    message = "Upstream download failed"
    for attempt in range(3):
        response = None
        try:
            with client.stream("GET", url, headers=headers) as response:
                status = response.status_code
                if status == 200:
                    deadline = time.monotonic() + 160
                    with tempfile.TemporaryFile() as staged:
                        size = 0
                        for data in response.iter_bytes(chunk_size=65536):
                            size += len(data)
                            if size > MAX_ARCHIVE or time.monotonic() > deadline:
                                raise CatalogError("Upstream size or download deadline exceeded")
                            staged.write(data)
                        if not size:
                            raise CatalogError("Empty response from upstream")
                        staged.seek(0)
                        return staged.read()
                if status not in (429, 500, 502, 503, 504):
                    raise CatalogError(f"Upstream HTTP {status}")
                message = f"Upstream HTTP {status} after retries"
        except httpx.TransportError as exc:
            current = exc
            while current is not None:
                if isinstance(current, ssl.SSLCertVerificationError):
                    raise CatalogError("Upstream TLS certificate verification failed") from exc
                current = current.__cause__
            message = f"Upstream transport failure ({type(exc).__name__})"
        if attempt < 2:
            wait_before_retry(response, attempt)
    raise CatalogError(message)


def windows_fstec_curl():
    system_root = os.getenv("SystemRoot")
    if os.name == "nt" and system_root:
        curl = Path(system_root) / "System32/curl.exe"
        if curl.is_file():
            return curl
    return None


def windows_fstec_document(curl, url, *, resumable=False, max_size=MAX_ARCHIVE):
    deadline = 1800 if resumable else 120
    transfer = ("--speed-time", "45", "--speed-limit", "1") if resumable else ("--compressed",)
    headers = [part for key, value in bda.request_headers(url).items() for part in ("--header", f"{key}: {value}")]
    with tempfile.TemporaryDirectory(prefix="audit-fetch-") as directory:
        output = Path(directory) / "response"
        status = ""
        attempts = 5 if resumable else 3
        for attempt in range(attempts):
            previous = output.stat().st_size if resumable and output.is_file() else 0
            resume = ["--continue-at", "-"] if resumable and previous else []
            try:
                result = subprocess.run([
                    str(curl), "--disable", "--proto", "=https", "--silent", "--show-error", "--fail",
                    "--connect-timeout", "15", "--max-time", str(deadline), "--max-filesize", str(max_size),
                    *transfer, *headers, *resume, "--write-out", "%{http_code}", "--output", str(output), url,
                ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
                    timeout=deadline + 20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except subprocess.TimeoutExpired as exc:
                raise CatalogError("FSTEC download deadline exceeded") from exc
            status = result.stdout.decode("ascii", errors="replace").strip()
            size = output.stat().st_size if output.is_file() else 0
            if size > max_size:
                raise CatalogError("FSTEC upstream size outside limits")
            if not result.returncode and status == ("206" if resume else "200") and size > previous:
                return output.read_bytes()
            if attempt + 1 == attempts:
                break
            if result.returncode in (6, 7, 18, 28, 52, 55, 56) or status in ("429", "500", "502", "503", "504"):
                time.sleep(attempt + 1)
                continue
            break
        if result.returncode == 28:
            raise CatalogError("FSTEC download deadline exceeded")
        if result.returncode == 60:
            raise CatalogError("Upstream TLS certificate verification failed")
        raise CatalogError(f"FSTEC download failed (HTTP {status or 'unavailable'}, curl {result.returncode})")


def official_documents(source, fetch):
    if source == "bda":
        urls = {}
        for category in bda.KINDS:
            urls.update(bda.index_cards(fetch(f"{bda.BASE}/{category}"), category))
        if len(urls) > MAX_FILES:
            raise CatalogError("Количество найденных карточек БДА превысило предел пакета.")
        yield from bda.software_documents(fetch, MAX_FILES - len(urls))
    else:
        urls = official_urls(source)
    for name, url in urls.items():
        data = fetch(url)
        if source == "bdu":
            try:
                with ZipFile(io.BytesIO(data)) as archive:
                    bdu.xml_member(archive)
                    if archive.testzip() is not None:
                        raise CatalogError("Проверка CRC выгрузки БДУ не прошла.")
            except BadZipFile as exc:
                raise CatalogError("Официальная выгрузка БДУ пришла в повреждённом ZIP.") from exc
        if source == "bda":
            next(bda.parse(data, url))
        yield name, url, data


def write_package(path, source, coverage, documents):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".catalog-", delete=False) as handle:
        staged = Path(handle.name)
    entries = []
    total = 0
    seen = set()
    try:
        with ZipFile(staged, "w", compression=ZIP_DEFLATED) as archive:
            for name, url, data in documents:
                total += len(data)
                if (total > MAX_ARCHIVE or len(entries) >= MAX_FILES or not safe_path(name)
                        or name.casefold() in seen or name.casefold() in ("manifest.json", signatures.NAME)):
                    raise CatalogError("Package limits or member names")
                seen.add(name.casefold())
                entries.append({"name": name, "url": url, "size": len(data), "sha256": sha256(data)})
                archive.writestr(name, data)
            if not entries:
                raise CatalogError("Empty catalog package")
            manifest = canonical({
                "schema_version": 1, "source": source, "coverage": coverage,
                "documents": sorted(entries, key=lambda item: item["name"]),
            })
            archive.writestr("manifest.json", manifest)
            signature = signatures.signed_manifest(manifest)
            if signature:
                archive.writestr(signatures.NAME, signature)
        if staged.stat().st_size > MAX_ARCHIVE:
            raise CatalogError("Portable archive exceeds size limit")
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)


def download(source, path, *, pages=1, page_size=1, recent=False):
    if source not in nvd.FEEDS and (pages != 1 or page_size != 1 or recent):
        raise CatalogError("Page options apply only to NVD")
    setting = "AUDIT_" + source.upper().replace("-", "_") + "_CA_BUNDLE"
    ca = os.getenv(setting) or os.getenv("AUDIT_SOURCE_CA_BUNDLE")
    if not ca and source in ("bda", "bdu") and (curl := windows_fstec_curl()):
        files = official_documents(source, lambda url: windows_fstec_document(curl, url, resumable=source == "bdu"))
        write_package(path, source, "complete" if source == "bdu" else "selection", files)
        return
    if ca:
        tls = ssl.create_default_context()
        tls.load_verify_locations(cafile=ca)
    else:
        tls = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with httpx.Client(verify=tls, follow_redirects=False, timeout=httpx.Timeout(25, connect=10),
                      headers={"User-Agent": "AuditLedger/0.1 catalog updater", "Accept-Encoding": "identity"}) as client:
        key = os.getenv("AUDIT_NVD_API_KEY") if source in nvd.FEEDS else None
        headers = {"apiKey": key} if key else None
        if source in nvd.FEEDS:
            if not 1 <= pages <= MAX_FILES or not 1 <= page_size <= 500:
                raise CatalogError("NVD page or page size limit exceeded")
            try:
                interval = max(6, int(os.getenv("AUDIT_NVD_REQUEST_INTERVAL", "6")))
            except ValueError as exc:
                raise CatalogError("Invalid NVD request interval") from exc
            files = nvd.documents(source, lambda url: retrieve(client, url, headers),
                                  pages=pages, size=page_size, pace=lambda: time.sleep(interval), recent=recent)
        else:
            files = official_documents(source, lambda url: retrieve(client, url, bda.request_headers(url)))
        write_package(path, source, "complete" if source == "bdu" else "selection", files)


def download_base(source, directory):
    directory.mkdir(parents=True, exist_ok=True)
    if source == "cve":
        path = directory / "cve-baseline.zip"
        ca = os.getenv("AUDIT_CVE_CA_BUNDLE") or os.getenv("AUDIT_SOURCE_CA_BUNDLE")
        context = ssl.create_default_context() if ca else truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if ca:
            context.load_verify_locations(cafile=ca)
        try:
            with httpx.Client(verify=context, follow_redirects=False, timeout=httpx.Timeout(45, connect=12),
                              headers={"User-Agent": "AuditLedger/0.1 catalog updater",
                                       "Accept-Encoding": "identity"}) as client:
                api_headers = {"Accept": "application/vnd.github+json"}
                token = os.getenv("AUDIT_CVE_GITHUB_TOKEN")
                if token:
                    api_headers["Authorization"] = f"Bearer {token}"
                asset = cve.pending_asset(directory)
                if asset is None:
                    releases = retrieve(client, cve.RELEASES, api_headers)
                    asset = cve.select_baseline(json_document(releases))
                    (directory / "cve-baseline.json").write_bytes(canonical(asset))
                for attempt in range(2):
                    try:
                        cve.download_baseline(client, asset, path)
                        break
                    except (cve.IncompleteDownload, httpx.TransportError):
                        if attempt:
                            raise
        except httpx.HTTPError as exc:
            raise CatalogError(f"Соединение с источником CVE прервалось ({type(exc).__name__}).") from exc
        return {"source": source, "path": str(path), "coverage": "baseline", **asset}
    path = directory / f"{source}.zip"
    download(source, path)
    return {"source": source, "path": str(path), "coverage": "complete" if source == "bdu" else "selection"}


def import_records(source, data, url):
    if source == "bda":
        return bda.parse(data, url)
    if source == "bdu":
        return bdu.parse(data)
    if source == "cve":
        return cve.parse(data)
    return nvd.parse(source, data)


def read_manifest(archive, entries):
    from typing import Literal

    from pydantic import Field

    from .model import StrictModel

    class Document(StrictModel):
        name: str = Field(max_length=240)
        url: str = Field(max_length=1024, pattern=r"^https://[^\s]+$")
        size: int = Field(gt=0, le=MAX_ARCHIVE, strict=True)
        sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    class Manifest(StrictModel):
        schema_version: Literal[1]
        source: Literal["bdu", "bda", "cve", "nvd-cve", "nvd-cpe", "nvd-match"]
        coverage: Literal["selection", "complete"]
        documents: list[Document] = Field(min_length=1, max_length=MAX_FILES)

    entry = entries.get("manifest.json")
    if not entry or entry.file_size > MAX_MANIFEST:
        raise CatalogError("Missing or oversized catalog manifest")
    sig_entry = entries.get(signatures.NAME)
    if sig_entry and sig_entry.file_size > 4096:
        raise CatalogError("Oversized catalog signature")
    content = archive.read(entry)
    signer = signatures.verify(content, archive.read(sig_entry) if sig_entry else None)
    try:
        manifest = Manifest.model_validate(json_document(content))
    except ValidationError as exc:
        raise CatalogError("Invalid or unsupported catalog manifest") from exc
    expected = {doc.name for doc in manifest.documents}
    reserved = {"manifest.json", signatures.NAME}
    if len(expected) != len(manifest.documents) or expected != entries.keys() - reserved or expected & reserved:
        raise CatalogError("Manifest files do not match archive")
    if manifest.coverage == "complete" and (manifest.source != "bdu" or len(manifest.documents) != 1):
        raise CatalogError("Complete snapshots are supported only for one BDU document")
    return manifest, signer


def publish(db, path, source):
    if path.stat().st_size > MAX_ARCHIVE:
        raise CatalogError("Portable archive exceeds size limit")
    try:
        with ZipFile(path) as archive:
            entries = zip_entries(archive, max_bytes=MAX_ARCHIVE + MAX_MANIFEST + 4096, max_entries=MAX_FILES + 2)
            manifest, signer = read_manifest(archive, entries)
            if manifest.source != source:
                raise CatalogError("Package cannot be installed into a different source")
            digests = {}
            for document in manifest.documents:
                metadata = entries[document.name]
                data = archive.read(metadata)
                if len(data) != document.size or sha256(data) != document.sha256:
                    raise CatalogError("Document size or checksum mismatch")
                digests[document.name] = document.sha256
            identity = manifest.model_dump(mode="json")
            identity["documents"].sort(key=lambda item: item["name"])
            digest = sha256(canonical(identity))
            prior = db.execute("""
                SELECT r.id, r.coverage FROM catalog_sources s
                JOIN catalog_revisions r ON r.id = s.active_revision WHERE s.name = %s
            """, (source,)).fetchone()
            if prior and prior["coverage"] == "complete" and manifest.coverage == "selection":
                raise CatalogError("A selection cannot replace an active complete revision")
            existing = db.execute("""
                SELECT id, record_count FROM catalog_revisions WHERE source = %s AND content_sha256 = %s
            """, (source, digest)).fetchone()
            if existing:
                if not prior:
                    activate(db, source, existing["id"])
                elif existing["id"] == prior["id"]:
                    activate(db, source, existing["id"])
                else:
                    db.execute("UPDATE catalog_sources SET last_error = NULL WHERE name = %s", (source,))
                return {"revision": str(existing["id"]), "records": existing["record_count"],
                        "coverage": manifest.coverage, "duplicate": True,
                        "activated": not prior or prior["id"] == existing["id"]}
            revision = db.execute("""
                INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage, manifest, signer_sha256)
                VALUES (%s, %s, %s, %s, %s, %s) RETURNING id
            """, (source, digest, f"package-v1:{digest[:16]}", manifest.coverage, Jsonb(identity), signer)).fetchone()["id"]
            total = 0
            for document in manifest.documents:
                data = archive.read(entries[document.name])
                db.execute("INSERT INTO catalog_documents VALUES (%s, %s, %s, %s, %s)",
                           (revision, document.name, document.url, data, digests[document.name]))
                count = insert_records(db, revision, document.name, import_records(source, data, document.url))
                if not count:
                    raise CatalogError("Empty upstream document")
                total += count
            db.execute("UPDATE catalog_revisions SET record_count = %s WHERE id = %s", (total, revision))
            changes = delta(db, revision, prior["id"] if prior else None, manifest.coverage, total)
            activate(db, source, revision)
            return {"revision": str(revision), "records": total, "coverage": manifest.coverage,
                    "duplicate": False, "activated": True, **changes}
    except (BadZipFile, EOFError, RuntimeError, NotImplementedError) as exc:
        raise CatalogError("Unreadable portable archive") from exc


def insert_records(db, revision, name, records):
    from psycopg.errors import UniqueViolation

    batch = []
    count = 0
    with db.cursor() as cur:
        statement = "INSERT INTO catalog_records VALUES (%s, %s, %s, %s, %s, %s)"
        try:
            for record in records:
                batch.append((revision, record.external_id, record.kind, Jsonb(record.data), name,
                              sha256(canonical(record.data))))
                count += 1
                if len(batch) == RECORD_BATCH:
                    cur.executemany(statement, batch)
                    batch.clear()
            if batch:
                cur.executemany(statement, batch)
        except UniqueViolation as exc:
            raise CatalogError("Duplicate upstream identifier in the revision") from exc
    return count


def delta(db, revision, previous, coverage, total):
    if previous is None:
        return {"added": total, "changed": 0, "absent_from_new_snapshot": 0}
    result = db.execute("""
        WITH n AS (SELECT external_id, sha256 FROM catalog_records WHERE revision_id = %s),
             o AS (SELECT external_id, sha256 FROM catalog_records WHERE revision_id = %s)
        SELECT count(*) FILTER (WHERE o.external_id IS NULL) AS added,
               count(*) FILTER (WHERE n.sha256 <> o.sha256) AS changed,
               count(*) FILTER (WHERE n.external_id IS NULL) AS absent
        FROM n FULL OUTER JOIN o USING (external_id)
    """, (revision, previous)).fetchone()
    return {"added": result["added"], "changed": result["changed"],
            "absent_from_new_snapshot": result["absent"] if coverage == "complete" else None}


def activate(db, source, revision):
    db.execute("""
        UPDATE catalog_sources SET active_revision = %s, last_success = clock_timestamp(), last_error = NULL
        WHERE name = %s
    """, (revision, source))


def update(source, path, *, online=False, pages=1, page_size=1, recent=False):
    from psycopg import Error

    with connect(autocommit=True) as db:
        if not db.execute("SELECT pg_try_advisory_lock(80477103, %s) AS held",
                          (SOURCES.index(source),)).fetchone()["held"]:
            raise CatalogError("Another operation is processing this source")
        db.execute("UPDATE catalog_sources SET last_attempt = clock_timestamp() WHERE name = %s", (source,))
        try:
            if online:
                if recent:
                    download(source, path, pages=pages, page_size=page_size, recent=True)
                else:
                    download(source, path, pages=pages, page_size=page_size)
            with db.transaction():
                db.execute("SET LOCAL statement_timeout = '15min'")
                return publish(db, path, source)
        except (CatalogError, OSError, Error, httpx.InvalidURL) as exc:
            message = str(exc) if isinstance(exc, CatalogError) else type(exc).__name__
            db.execute("UPDATE catalog_sources SET last_error = %s WHERE name = %s", (message[:240], source))
            raise CatalogError(message) from exc


def rollback(source, revision):
    with connect() as db:
        if not db.execute("SELECT pg_try_advisory_xact_lock(80477103, %s) AS held",
                          (SOURCES.index(source),)).fetchone()["held"]:
            raise CatalogError("Another operation is processing this source")
        found = db.execute("SELECT id FROM catalog_revisions WHERE source = %s AND id = %s",
                           (source, revision)).fetchone()
        if not found:
            raise CatalogError("Unknown revision for this source")
        db.execute("UPDATE catalog_sources SET active_revision = %s WHERE name = %s", (revision, source))
