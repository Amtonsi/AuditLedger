import functools
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from hashlib import file_digest, sha256
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import is_zipfile

import httpx
from jsonschema import Draft7Validator
from referencing import Registry

from ..db import ROOT
from .base import CatalogError, Record, json_document


SCHEMAS = {"5.0": "5.0.0", "5.1": "5.1.1", "5.1.1": "5.1.1", "5.2": "5.2.0", "5.2.0": "5.2.0"}
SAMPLE_URLS = {
    "CVE-1999-0001.json": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/1999/0xxx/CVE-1999-0001.json",
}
RELEASES = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=40"
RELEASE_FILES = "https://github.com/CVEProject/cvelistV5/releases/download/"
BASELINE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})_all_CVEs_at_midnight\.zip(?:\.zip)?")
MAX_BASELINE = 2 * 1024**3
RANGE_BYTES = 1024**2
RANGE_WORKERS = 12
ASSET_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}


class IncompleteDownload(CatalogError):
    pass


def select_baseline(releases):
    if not isinstance(releases, list):
        raise CatalogError("GitHub вернул неожиданный список выпусков CVE.")
    matches = []
    for release in releases:
        if not isinstance(release, dict) or release.get("draft") or not isinstance(release.get("assets"), list):
            continue
        tag = release.get("tag_name")
        if not isinstance(tag, str) or not re.fullmatch(r"cve_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{4}Z", tag):
            continue
        for asset in release["assets"]:
            if not isinstance(asset, dict):
                continue
            name = asset.get("name")
            match = BASELINE.fullmatch(name) if isinstance(name, str) else None
            if match and asset.get("browser_download_url") == RELEASE_FILES + tag + "/" + name:
                matches.append((match.group(1), tag, name, asset))
    if not matches:
        raise CatalogError("В выпусках CVE Project не найден ежедневный полный архив.")
    day, _, name, asset = max(matches, key=lambda item: item[:3])
    size, checksum = asset.get("size"), asset.get("digest")
    if type(size) is not int or not 0 < size <= MAX_BASELINE:
        raise CatalogError("Размер архива CVE выходит за пределы загрузчика.")
    if not isinstance(checksum, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", checksum):
        raise CatalogError("В выпуске CVE отсутствует подтверждённая контрольная сумма SHA-256.")
    return {"date": day, "asset": name, "url": asset["browser_download_url"], "size": size,
            "sha256": checksum.removeprefix("sha256:")}


def verified_metadata(metadata):
    if not isinstance(metadata, dict) or any(not isinstance(metadata.get(key), str)
                                            for key in ("url", "date", "asset", "sha256")):
        raise CatalogError("Метаданные архива CVE недействительны.")
    directory, _, _ = metadata["url"].rpartition("/")
    tag = directory.rsplit("/", 1)[-1]
    asset = {"name": metadata["asset"], "browser_download_url": metadata["url"],
             "size": metadata.get("size"), "digest": "sha256:" + metadata["sha256"]}
    verified = select_baseline([{"tag_name": tag, "assets": [asset]}])
    if verified["date"] != metadata["date"]:
        raise CatalogError("Дата архива CVE расходится с выпуском.")
    return verified


def cached_asset(directory):
    with (directory / "cve-baseline.json").open("rb") as stream:
        return verified_metadata(json_document(stream.read(4096)))


def pending_asset(directory):
    try:
        asset = cached_asset(directory)
        parts = directory / f".cve-{asset['sha256']}.chunks"
        return asset if parts.is_dir() and any(part.name.isascii() and part.name.isdecimal()
                                               for part in parts.iterdir()) else None
    except (ValueError, OSError):
        return None


def range_headers(start, size):
    return {"Range": f"bytes={start}-{min(start + RANGE_BYTES, size) - 1}"}


def range_bytes(response, start, size, deadline):
    end = min(start + RANGE_BYTES, size) - 1
    if response.status_code != 206 or response.headers.get("Content-Range") != f"bytes {start}-{end}/{size}":
        raise CatalogError("Сервер вернул неожиданный диапазон байтов CVE.")
    data = bytearray()
    for chunk in response.iter_raw(chunk_size=64 * 1024):
        if len(data) + len(chunk) > end - start + 1 or time.monotonic() > deadline:
            raise CatalogError("Получен слишком большой диапазон CVE или истекло время загрузки.")
        data.extend(chunk)
    if len(data) != end - start + 1:
        raise CatalogError("Получен неполный диапазон архива CVE.")
    return data


def download_ranges(client, response, asset, staged, deadline):
    folder = staged.with_suffix(".chunks")
    folder.mkdir(exist_ok=True)
    total = asset["size"]
    offsets = range(0, total, RANGE_BYTES)
    try:
        workers = int(os.getenv("AUDIT_CVE_DOWNLOAD_WORKERS", RANGE_WORKERS))
    except ValueError as exc:
        raise CatalogError("AUDIT_CVE_DOWNLOAD_WORKERS должен быть от 1 до 32.") from exc
    if not 1 <= workers <= 32:
        raise CatalogError("AUDIT_CVE_DOWNLOAD_WORKERS должен быть от 1 до 32.")

    def fetch_range(start):
        path = folder / str(start)
        if path.is_file() and path.stat().st_size == min(RANGE_BYTES, total - start):
            return
        for attempt in range(3):
            if time.monotonic() > deadline:
                raise CatalogError("Истекло время загрузки диапазона CVE.")
            try:
                if start == 0 and attempt == 0:
                    data = range_bytes(response, start, total, deadline)
                else:
                    with client.stream("GET", response.request.url, headers=range_headers(start, total)) as partial:
                        data = range_bytes(partial, start, total, deadline)
                part = path.with_suffix(".tmp")
                part.write_bytes(data)
                part.replace(path)
                return
            except (httpx.TransportError, CatalogError):
                if attempt == 2 or time.monotonic() > deadline:
                    raise
                time.sleep(1 + attempt)

    missing = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = [pool.submit(fetch_range, start) for start in offsets]
        for future in as_completed(pending):
            try:
                future.result()
            except (httpx.TransportError, CatalogError):
                missing += 1
    if missing:
        raise IncompleteDownload(f"Получено {len(offsets) - missing} из {len(offsets)} диапазонов CVE. "
                                 "Повторная загрузка продолжится с сохранённых частей.")
    with staged.open("wb") as stream:
        for start in offsets:
            stream.write((folder / str(start)).read_bytes())
    return folder, offsets


def save_baseline(client, response, asset, path, staged):
    if response.status_code not in (200, 206):
        raise CatalogError(f"Загрузка архива CVE завершилась с HTTP {response.status_code}.")
    deadline = time.monotonic() + 60 * 60
    ranges = None
    if response.status_code == 206:
        ranges = download_ranges(client, response, asset, staged, deadline)
    else:
        size = 0
        with staged.open("wb") as handle:
            for chunk in response.iter_raw(chunk_size=64 * 1024):
                size += len(chunk)
                if size > asset["size"] or time.monotonic() > deadline:
                    raise CatalogError("Загрузка архива CVE превысила ожидаемый размер или время.")
                handle.write(chunk)
    if staged.stat().st_size != asset["size"]:
        raise IncompleteDownload("Доступна только часть архива CVE. Повторите загрузку для возобновления.")
    if not verified_file(staged, asset):
        staged.unlink(missing_ok=True)
        if ranges:
            clear_ranges(*ranges)
        raise CatalogError("SHA-256 или структура ZIP архива CVE не совпадает с выпуском.")
    staged.replace(path)
    if ranges:
        clear_ranges(*ranges)


def clear_ranges(parts, offsets):
    for start in offsets:
        (parts / str(start)).unlink(missing_ok=True)
    for attempt in range(10):
        try:
            parts.rmdir()
            return
        except OSError as exc:
            if getattr(exc, "winerror", None) not in (5, 32, 145) or attempt == 9:
                return
            time.sleep(0.1)


def verified_file(path, asset):
    if not path.is_file() or path.stat().st_size != asset["size"]:
        return False
    with path.open("rb") as current:
        return file_digest(current, "sha256").hexdigest() == asset["sha256"] and is_zipfile(path)


@contextmanager
def download_lock(directory):
    with (directory / ".cve-download.lock").open("a+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt

                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise CatalogError("Этот каталог уже используется для загрузки CVE.") from exc
        yield


def download_baseline(client, asset, path):
    with download_lock(path.parent):
        return download_to_cache(client, asset, path)


def download_to_cache(client, asset, path):
    if verified_file(path, asset):
        return
    staged = path.with_name(f".cve-{asset['sha256']}.partial")
    if verified_file(staged, asset):
        staged.replace(path)
        return
    request_headers = range_headers(0, asset["size"])
    with client.stream("GET", asset["url"], headers=request_headers) as response:
        if response.status_code not in (301, 302, 303, 307, 308):
            save_baseline(client, response, asset, path, staged)
            return
        location = response.headers.get("Location", "")
    destination = urlsplit(location)
    if destination.scheme != "https" or destination.netloc not in ASSET_HOSTS:
        raise CatalogError("Архив CVE перенаправлен на неподдерживаемый адрес.")
    with client.stream("GET", location, headers=request_headers) as response:
        save_baseline(client, response, asset, path, staged)


@functools.lru_cache
def validator(version):
    path = ROOT / "contracts/upstream/cve" / (SCHEMAS[version] + ".json")
    schema = json_document(path.read_bytes())
    return Draft7Validator(schema, registry=Registry())


def parse(data):
    doc = json_document(data)
    if not isinstance(doc, dict) or doc.get("dataType") != "CVE_RECORD":
        raise CatalogError("Expected a CVE Program CVE_RECORD")
    version = doc.get("dataVersion")
    if not isinstance(version, str) or version not in SCHEMAS:
        raise CatalogError("Unsupported CVE Program dataVersion")
    error = next(validator(version).iter_errors(doc), None)
    if error is not None:
        loc = ".".join(str(part) for part in error.absolute_path) or "document"
        raise CatalogError(f"CVE Program schema validation failed at {loc}")
    metadata = doc["cveMetadata"]
    external = metadata.get("cveId", "")
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", external):
        raise CatalogError("Invalid CVE Program ID")
    containers = doc["containers"]
    groups = [{"origin": "cna", "data": containers["cna"]}]
    for adp in containers.get("adp", []):
        provider = adp.get("providerMetadata", {}).get("shortName")
        origin = "cve_program" if adp.get("title") == "CVE Program Container" and provider == "CVE" else "adp"
        groups.append({"origin": origin, "data": adp})
    yield Record(external, "vulnerability", {
        "state": metadata["state"], "data_version": version, "metadata": metadata, "containers": groups,
    })
