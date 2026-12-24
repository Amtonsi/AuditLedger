"""Ограничивает время чтения одного файла, чтобы зависшее сетевое монтирование не блокировало веб-запрос."""

import json
import os
import stat
import sys


def regular(info, kind):
    reparse = getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return kind(info.st_mode) and not reparse


def read_export(path, limit):
    try:
        if not regular(os.lstat(path), stat.S_ISREG):
            return 3
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return 3
            data = stream.read(limit + 1)
        if not 0 < len(data) <= limit:
            return 4
        sys.stdout.buffer.write(data)
        return 0
    except PermissionError:
        return 2
    except OSError:
        return 3


def list_exports(path, limit):
    try:
        if not regular(os.lstat(path), stat.S_ISDIR):
            return 3
        names = []
        with os.scandir(path) as directory:
            for index, entry in enumerate(directory):
                if index >= limit:
                    return 4
                if entry.name.endswith((".oval-results.xml", ".oval-syschar.xml", ".inventory.json",
                                        ".windows-snapshot.json", ".windows-snapshot.json.gz")):
                    names.append(entry.name)
        sys.stdout.buffer.write(json.dumps(sorted(names), ensure_ascii=True).encode("ascii"))
        return 0
    except PermissionError:
        return 2
    except OSError:
        return 3


def check_folder(path, _limit):
    # Отклонять ссылки и точки соединения Windows в любом месте пути, настроенного через интерфейс.
    try:
        original = path
        while True:
            if not regular(os.lstat(path), stat.S_ISDIR):
                return 3
            parent = os.path.dirname(path)
            if path == parent:
                break
            path = parent
        with os.scandir(original):
            return 0
    except PermissionError:
        return 2
    except OSError:
        return 3


if __name__ == "__main__":
    procedure = {"read": read_export, "list": list_exports, "check-folder": check_folder}[sys.argv[1]]
    raise SystemExit(procedure(sys.argv[3], int(sys.argv[2])))
