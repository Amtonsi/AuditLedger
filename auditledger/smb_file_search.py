"""Читает метаданные каталогов на явно разрешённых общих ресурсах SMB."""

from contextlib import contextmanager
from ipaddress import IPv4Address
import json
import ntpath
import sys
from time import monotonic
from typing import Annotated
from uuid import uuid4

from pydantic import Field, StringConstraints, model_validator
from smbprotocol.connection import Connection
from smbprotocol.exceptions import NoMoreFiles, NoSuchFile, SMBException
from smbprotocol.file_info import FileAttributes, FileInformationClass
from smbprotocol.open import CreateDisposition, CreateOptions, DirectoryAccessMask, ImpersonationLevel, Open, QueryDirectoryFlags, ShareAccess
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

from . import file_inventory
from .model import StrictModel


MAX_RESULTS = 4000
MAX_RUNTIME = 24


class Folder(StrictModel):
    share: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$")]
    path: Annotated[str, StringConstraints(max_length=240)] = ""
    extensions: list[Annotated[str, StringConstraints(pattern=r"^[a-z0-9]{1,12}$")]] = Field(
        default_factory=lambda: ["exe", "dll", "sys", "msi", "msix"], min_length=1, max_length=16,
    )

    @model_validator(mode="after")
    def validate_path(self):
        if self.path and not all(
                file_inventory.local_name(name) for name in self.path.split("\\")):
            raise ValueError("Expected an approved share and relative Windows directory")
        return self


class DirectoryConnection(Connection):
    def receive(self, request, wait=True, timeout=None, resolve_symlinks=False):
        return super().receive(request, wait=wait, timeout=timeout, resolve_symlinks=False)


@contextmanager
def open_directory(tree, path):
    handle = Open(tree, path)
    handle.create(ImpersonationLevel.Impersonation, DirectoryAccessMask.FILE_LIST_DIRECTORY |
                  DirectoryAccessMask.FILE_READ_ATTRIBUTES, 0,
                  ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE,
                  CreateDisposition.FILE_OPEN, CreateOptions.FILE_DIRECTORY_FILE | CreateOptions.FILE_OPEN_REPARSE_POINT)
    try:
        if handle.file_attributes & FileAttributes.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Reparse point")
        yield handle
    finally:
        handle.close()


def directory_entries(tree, path):
    with open_directory(tree, path) as handle:
        flags = QueryDirectoryFlags.SMB2_RESTART_SCANS
        while True:
            try:
                entries = handle.query_directory("*", FileInformationClass.FILE_ID_BOTH_DIRECTORY_INFORMATION,
                                                 flags=flags)
            except (NoMoreFiles, NoSuchFile):
                return
            if not entries:
                return
            for entry in entries:
                yield entry
            flags = 0


def search_folder(tree, folder, deadline, limit):
    rows, pending = [], [folder.path]
    skipped = errors = 0
    limited = False
    components = folder.path.split("\\")
    try:
        for end in range(1, len(components)):
            with open_directory(tree, "\\".join(components[:end])):
                pass
    except (SMBException, OSError, ValueError):
        return {"files": [], "errors": 1, "reparse_skipped": 0, "limited": False, "status": "unavailable"}
    while pending and not limited:
        path = pending.pop()
        try:
            for entry in directory_entries(tree, path):
                if monotonic() >= deadline:
                    limited = True
                    break
                name = entry["file_name"].get_value().decode("utf-16-le")
                if name in (".", ".."):
                    continue
                if not file_inventory.local_name(name):
                    errors += 1
                    continue
                child = ntpath.join(path, name)
                attrs = entry["file_attributes"].get_value()
                if attrs & FileAttributes.FILE_ATTRIBUTE_REPARSE_POINT:
                    skipped += 1
                elif len(child) > 384:
                    errors += 1
                elif attrs & FileAttributes.FILE_ATTRIBUTE_DIRECTORY:
                    pending.append(child)
                elif ntpath.splitext(name)[1][1:].casefold() in folder.extensions:
                    if len(rows) >= limit:
                        limited = True
                        break
                    rows.append({"path": child, "size": entry["end_of_file"].get_value()})
        except (SMBException, OSError, ValueError):
            if path == folder.path:
                return {"files": [], "errors": 1, "reparse_skipped": 0, "limited": False, "status": "unavailable"}
            errors += 1
        if monotonic() >= deadline:
            limited = True
    return {"files": rows, "errors": errors, "reparse_skipped": skipped, "limited": limited,
            "status": "partial" if errors or limited else "complete"}


def search(asset, username, secret, folders):
    connection = DirectoryConnection(uuid4(), str(IPv4Address(asset)), port=445, require_signing=True)
    deadline = monotonic() + MAX_RUNTIME
    results, remaining = [], MAX_RESULTS
    try:
        connection.connect(timeout=5)
        session = Session(connection, username=username, password=secret,
                          require_encryption=connection.supports_encryption, auth_protocol="ntlm")
        session.connect()
        for folder in folders:
            outcome = {"share": folder.share, "path": folder.path, "status": "skipped", "files": []}
            if monotonic() < deadline and remaining:
                tree = TreeConnect(session, rf"\\{asset}\{folder.share}")
                try:
                    tree.connect(require_secure_negotiate=True)
                    if not tree.is_dfs_share:
                        outcome.update(search_folder(tree, folder, deadline, remaining))
                    else:
                        outcome["status"] = "untrusted"
                except (SMBException, OSError):
                    outcome["status"] = "unavailable"
                finally:
                    try:
                        tree.disconnect()
                    except (SMBException, OSError):
                        pass
            remaining -= len(outcome["files"])
            results.append(outcome)
        return {"status": "complete" if all(row["status"] == "complete" for row in results) else "partial",
                "folders": results}
    except (SMBException, OSError):
        return {"status": "unavailable", "folders": results}
    finally:
        if connection.transport is not None:
            connection.disconnect(close=False, timeout=1)


if __name__ == "__main__":
    request = json.load(sys.stdin)
    folders = [Folder.model_validate(folder) for folder in request["folders"]]
    result = search(request["asset"], request["username"], request["secret"], folders)
    sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8"))
