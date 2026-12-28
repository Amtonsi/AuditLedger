"""The offline comparison guide must agree with the published archive, including each direction."""
from collections import Counter
from html.parser import HTMLParser
import json
from pathlib import Path
import unittest


DOCS = Path(__file__).resolve().parents[1] / "docs"


class MatrixReader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.matrices = {}
        self.priority = {}
        self.evidence = {}
        self.resources = []
        self.anchors = []
        self.ids = []
        self.table = self.cell = None
        self.counts = {}
        self.visible = {}
        self.system = None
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
            if self.system in self.counts:
                raise ValueError("duplicate system")
            self.counts[self.system] = {}
            self.visible[self.system] = []
        if tag == "b" and "data-count" in fields:
            self.metric = fields["data-count"]
            if self.metric in self.counts[self.system]:
                raise ValueError("duplicate metric")
            self.value = []
        if tag == "table":
            for name, target in (("matrix", self.matrices), ("priority-counts", self.priority),
                                 ("evidence-counts", self.evidence)):
                if name in fields.get("class", "").split():
                    if self.system in target:
                        raise ValueError("duplicate table")
                    self.table = target[self.system] = []
        if self.table is not None:
            if tag == "tr":
                self.table.append([])
            elif tag in ("th", "td"):
                self.cell = []

    def handle_data(self, data):
        if self.system and self.table is None:
            self.visible[self.system].append(data)
        if self.metric:
            self.value.append(data)
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag == "section":
            self.system = None
        if tag == "b" and self.metric:
            self.counts[self.system][self.metric] = int("".join("".join(self.value).split()))
            self.metric = None
        if tag in ("th", "td") and self.cell is not None:
            self.table[-1].append("".join(self.cell).strip())
            self.cell = None
        elif tag == "table":
            self.table = None


class SavedAnswerGuideTests(unittest.TestCase):
    def test_a_duplicate_cannot_overwrite_a_visible_value(self):
        for element in ('<b data-count="true-to-unknown">71</b>',
                        '<table class="matrix"></table>', '<table class="counts priority-counts"></table>',
                        '<table class="counts evidence-counts"></table>',
                        '<section class="view" id="data-windows7"></section>'):
            with self.subTest(element=element), self.assertRaisesRegex(ValueError, "duplicate"):
                MatrixReader().feed('<section class="view" id="data-total">' + element * 2 + '</section>')

    def test_headline_counts_distinguish_true_directions_and_all_unknowns(self):
        guide = MatrixReader()
        guide.feed((DOCS / "acceptance/saved-answer-quality.html").read_text(encoding="utf-8"))
        archive = json.loads((DOCS / "acceptance/scanoval-matrix-qa33.json").read_bytes())
        report = json.loads((DOCS / "acceptance/scanoval-reconciliation.json").read_bytes())
        summaries = {"total": report["total"], **report["by_system"]}
        self.assertEqual(guide.counts.keys(), summaries.keys())
        self.assertEqual(guide.priority.keys(), summaries.keys())
        for key, data in {"total": archive["total"], **archive["by_system"]}.items():
            with self.subTest(system=key):
                matrix = data["independent_snapshot"]["matrix"]
                reference = summaries[key]["independent_snapshot"]
                reasons = reference["unknown_by_reason"]
                both = matrix["true"]["true"]
                before = sum(matrix["true"].values())
                after = sum(row["true"] for row in matrix.values())
                text = "".join(guide.visible[key]).replace("\u202f", "").replace("\u00a0", "")
                lost, gained = before - both, after - both
                self.assertIn(f"· {reference['rows']} пар", text)
                self.assertIn(f"В {lost} парах", text)
                self.assertIn(f"{before} − {lost} + {gained} = {after}", text)
                self.assertIn(f"({lost} + {gained})", text)
                self.assertIn(f"совпали в {reference['matched']} парах и различались в {reference['different']}", text)
                self.assertIn(f"true в {matrix['true']['unknown']} и false в {matrix['false']['unknown']}", text)
                self.assertIn(f"Эти {matrix['true']['unknown']} уже учтены", text)
                self.assertIn(f"Из совпавших пар {reference['matched_boolean']} имеют", text)
                self.assertEqual(guide.counts[key], {
                    "scanoval": before, "both": both,
                    "scanoval-only": before - both, "auditledger-only": after - both,
                    "true-to-false": matrix["true"]["false"],
                    "true-to-unknown": matrix["true"]["unknown"],
                    "true-to-unevaluated": matrix["true"]["not evaluated"],
                    "no-observation": reasons["object_missing"], "incomparable": reasons["comparison"],
                    "one-true": before + after - 2 * both, "difference": abs(before - after),
                    "unknown": sum(row["unknown"] for row in matrix.values()),
                    "to-unknown": matrix["true"]["unknown"] + matrix["false"]["unknown"],
                    "both-unknown": matrix["unknown"]["unknown"],
                })
                self.assertEqual(reasons["object_missing"] + reasons["comparison"],
                                 guide.counts[key]["to-unknown"])
                headers, *rows = guide.priority[key]
                self.assertEqual(headers, ["AuditLedger", "Проверки уязвимостей", "Инвентаризация",
                                           "Класс не указан", "Всего"])
                self.assertEqual([row[0] for row in rows], ["Не хватает данных", "Нет", "Не вычислено", "Всего"])
                unknown = reference["reference_true"]["unknown_by_class"]
                opposite = reference["opposite_by_direction"]["true_to_false"]
                missing = matrix["true"]["not evaluated"]
                counts = [[int("".join(value.split())) for value in row[1:]] for row in rows]
                self.assertEqual(counts[:-1], [
                    [unknown["vulnerability"], unknown["inventory"], 0, matrix["true"]["unknown"]],
                    [opposite["vulnerability"], opposite["inventory"], 0, matrix["true"]["false"]],
                    [0, 0, missing, missing],
                ])
                self.assertEqual(counts[-1], [sum(column) for column in zip(*counts[:-1], strict=True)])
                self.assertEqual(counts[-1][-1], before - both)
                for row in counts:
                    self.assertEqual(sum(row[:-1]), row[-1])

    def test_unknown_kinds_are_exclusive_and_preserve_the_reference_answer(self):
        guide = MatrixReader()
        guide.feed((DOCS / "acceptance/saved-answer-quality.html").read_text(encoding="utf-8"))
        source = json.loads((DOCS / "acceptance/oval-unknown-windows.json").read_bytes())
        labels = {"mixed": "Несколько типов", "registry": "Реестр", "variable": "Переменные",
                  "textfilecontent54": "Содержимое текста", "file": "Файлы", "wmi57": "WMI"}
        self.assertCountEqual(guide.evidence, ("total", "windows7", "windows10"))
        for key, table in guide.evidence.items():
            with self.subTest(system=key):
                yes, no = Counter(), Counter()
                for name, part in source["by_profile"].items():
                    if key == "total" or name.startswith(key + "-"):
                        yes.update(part["true"]["by"]["kind"])
                        no.update(part["false"]["by"]["kind"])
                self.assertEqual(table[0], ["Тип данных в архиве", "Да", "Нет", "Всего"])
                self.assertEqual([row[0] for row in table[1:]], [*labels.values(), "Всего"])
                counts = [[int("".join(v.split())) for v in row[1:]] for row in table[1:]]
                self.assertEqual(counts[:-1], [[yes[k], no[k], yes[k] + no[k]] for k in labels])
                self.assertEqual(counts[-1], [yes.total(), no.total(), guide.counts[key]["to-unknown"]])
                self.assertEqual(yes.total(), guide.counts[key]["true-to-unknown"])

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
