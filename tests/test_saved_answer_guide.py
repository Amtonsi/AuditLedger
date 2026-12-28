"""The offline comparison guide must agree with the published archive, including each direction."""
from html.parser import HTMLParser
import json
from pathlib import Path
import unittest


DOCS = Path(__file__).resolve().parents[1] / "docs"


class MatrixReader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.matrices = {}
        self.resources = []
        self.anchors = []
        self.ids = []
        self.table = self.cell = None
        self.counts = {}
        self.metric = None

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if "id" in fields:
            self.ids.append(fields["id"])
        if tag in ("script", "iframe", "form", "link") or "src" in fields:
            self.resources.append(tag)
        if tag == "a":
            self.anchors.append(fields["href"])
        if tag == "section" and "view" in fields.get("class", "").split():
            self.system = fields["id"].removeprefix("data-")
            self.counts[self.system] = {}
        if tag == "b" and "data-count" in fields:
            self.metric = fields["data-count"]
            self.value = []
        if tag == "table" and fields.get("class") == "matrix":
            self.table = self.matrices[self.system] = []
        if self.table is not None:
            if tag == "tr":
                self.table.append([])
            elif tag in ("th", "td"):
                self.cell = []

    def handle_data(self, data):
        if self.metric:
            self.value.append(data)
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag == "b" and self.metric:
            self.counts[self.system][self.metric] = int("".join("".join(self.value).split()))
            self.metric = None
        if tag in ("th", "td") and self.cell is not None:
            self.table[-1].append("".join(self.cell).strip())
            self.cell = None
        elif tag == "table":
            self.table = None


class SavedAnswerGuideTests(unittest.TestCase):
    def test_headline_counts_distinguish_true_directions_and_all_unknowns(self):
        guide = MatrixReader()
        guide.feed((DOCS / "acceptance/saved-answer-quality.html").read_text(encoding="utf-8"))
        archive = json.loads((DOCS / "acceptance/scanoval-matrix-qa33.json").read_bytes())
        for key, data in {"total": archive["total"], **archive["by_system"]}.items():
            with self.subTest(system=key):
                matrix = data["independent_snapshot"]["matrix"]
                both = matrix["true"]["true"]
                before = sum(matrix["true"].values())
                after = sum(row["true"] for row in matrix.values())
                self.assertEqual(guide.counts[key], {
                    "scanoval": before, "both": both,
                    "scanoval-only": before - both, "auditledger-only": after - both,
                    "one-true": before + after - 2 * both, "difference": abs(before - after),
                    "unknown": sum(row["unknown"] for row in matrix.values()),
                    "to-unknown": matrix["true"]["unknown"] + matrix["false"]["unknown"],
                    "both-unknown": matrix["unknown"]["unknown"],
                })

    def test_no_external_dependencies_or_broken_anchors(self):
        guide = MatrixReader()
        page = (DOCS / "acceptance/saved-answer-quality.html").read_text(encoding="utf-8")
        guide.feed(page)
        for label in ("Скачать HTML.age", "Скачать PDF.age"):
            self.assertIn(label, page)
        self.assertEqual(guide.resources, [])
        self.assertEqual(len(guide.ids), len(set(guide.ids)))
        self.assertTrue(guide.anchors)
        self.assertTrue(all(ref.startswith("#") and ref[1:] in guide.ids for ref in guide.anchors))

    def test_cells_and_margins_match_independent_snapshots(self):
        guide = MatrixReader()
        guide.feed((DOCS / "acceptance/saved-answer-quality.html").read_text(encoding="utf-8"))
        archive = json.loads((DOCS / "acceptance/scanoval-matrix-qa33.json").read_bytes())
        expected = {"total": archive["total"], **archive["by_system"]}
        self.assertEqual(guide.matrices.keys(), expected.keys())
        for key, data in expected.items():
            with self.subTest(system=key):
                reference = data["independent_snapshot"]
                columns, *rows = guide.matrices[key]
                matrix = reference["matrix"]
                states = columns[1:-1]
                self.assertCountEqual(states, matrix.keys())
                self.assertEqual([row[0] for row in rows[:-1]], states)
                numbers = [[int("".join(v.split())) for v in row[1:]] for row in rows]
                cells = [[matrix[a][b] for b in states] for a in states]
                self.assertEqual(numbers[:-1], [r + [sum(r)] for r in cells])
                self.assertEqual(numbers[-1], [sum(c) for c in zip(*cells)] + [reference["rows"]])
