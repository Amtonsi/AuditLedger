"""Verify offline HTML structure and the byte-for-byte source archive."""

import argparse
import hashlib
import json
from html.parser import HTMLParser
from pathlib import Path
from zipfile import ZipFile


class Guide(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.targets = set()
        self.chapters = 0
        self.listed = {}
        self.assets = 0
        self.path = None
        self.lines = None

    def handle_starttag(self, tag, values):
        attrs = dict(values)
        if key := attrs.get("id"):
            assert key not in self.ids, key
            self.ids.add(key)
            if tag == "section" and key.startswith("chapter-"):
                self.chapters += 1
        if (href := attrs.get("href", "")).startswith("#"):
            self.targets.add(href[1:])
        if src := attrs.get("src"):
            assert src.startswith("data:"), src
            self.assets += 1
        if tag == "details" and attrs.get("class") == "source":
            self.path = attrs["data-path"]
        if tag == "pre" and attrs.get("class") == "listing":
            self.lines = []

    def handle_data(self, data):
        if self.lines is not None:
            self.lines.append(data)

    def handle_endtag(self, tag):
        if tag == "pre" and self.lines is not None:
            self.listed[self.path] = "".join(self.lines)
            self.lines = None


def verify(directory):
    summary = json.loads((directory / "build-summary.json").read_bytes())
    index = {row["path"]: row for row in json.loads((directory / "source-index.json").read_bytes())}
    guide = Guide()
    guide.feed((directory / "manual.html").read_text(encoding="utf-8"))
    assert guide.chapters == 6
    assert not guide.targets - guide.ids, guide.targets - guide.ids
    checksums = dict(line.split("  ", 1)[::-1] for line in
                     (directory / "source-manifest.sha256").read_text(encoding="utf-8").splitlines())
    with ZipFile(directory / "source-snapshot.zip") as archive:
        assert set(index) == set(archive.namelist()) == set(checksums)
        for name, row in index.items():
            data = archive.read(name)
            assert len(data) == row["bytes"], name
            assert hashlib.sha256(data).hexdigest() == row["sha256"] == checksums[name], name
            if "encoding" in row:
                expected = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
                assert guide.listed[name] == expected, name
    assert len(guide.listed) == summary["listings"]
    assert len(guide.ids) > summary["listings"]
    return {"verified": True, **summary, "internal_targets": len(guide.targets), "embedded_images": guide.assets}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    target = parser.parse_args().directory
    result = json.dumps(verify(target), ensure_ascii=False, indent=2)
    (target / "structural-verification.json").write_text(result + "\n", encoding="utf-8")
    print(result)
