import stat
from pathlib import PurePosixPath

from .base import CatalogError


MAX_ARCHIVE = 85 * 1024**2


def safe_path(name):
    import re

    return (len(name) <= 240 and all(
        re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part)
        for part in name.split("/")
    ) and str(PurePosixPath(name)) == name)


def zip_entries(archive, *, max_bytes, max_entries, directories=False):
    entries = {}
    seen = set()
    count, total = 0, 0
    for item in archive.infolist():
        count += 1
        name = item.filename.rstrip("/") if item.is_dir() else item.filename
        mode = stat.S_IFMT(item.external_attr >> 16)
        if (not safe_path(name) or name.casefold() in seen or item.orig_filename != item.filename
                or item.flag_bits & 1 or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
                or (item.is_dir() and not directories) or (not item.is_dir() and mode == stat.S_IFDIR)):
            raise CatalogError("Unsafe or ambiguous ZIP member")
        seen.add(name.casefold())
        total += item.file_size
        if count > max_entries or total > max_bytes:
            raise CatalogError("ZIP expansion limit exceeded")
        if not item.is_dir():
            entries[name] = item
    return entries
