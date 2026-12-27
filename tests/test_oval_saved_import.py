"""Structural checks for saved OVAL Results using synthetic inventory rows."""

from unittest import TestCase

from auditledger import oval
from auditledger.sources.base import CatalogError


ROW = '<r:definition definition_id="oval:example:def:1" version="1" class="inventory" result="true"/>'
OTHER = ROW.replace("def:1", "def:2")
SYSTEM = f"<r:system><r:definitions>{ROW}</r:definitions></r:system>"
RESULTS = f"<r:results>{SYSTEM}</r:results>"


def load(content):
    xml = (f'<r:oval_results xmlns:r="{oval.NS["r"]}" xmlns:d="{oval.NS["d"]}" xmlns:x="urn:extra">'
           f"{content}</r:oval_results>")
    return oval.parse(xml.encode())


class SavedResultsTests(TestCase):
    def test_duplicate_containers_cannot_be_hidden_by_empty_or_split_siblings(self):
        for extra in ("<r:results/>", "<r:results><r:system/></r:results>"):
            with self.subTest(extra=extra), self.assertRaises(CatalogError):
                load(RESULTS + extra)
        for extra in ("<r:system/>", "<r:definitions/>", f"<r:definitions>{OTHER}</r:definitions>"):
            end = "</r:results>" if extra.startswith("<r:system") else "</r:system>"
            with self.subTest(extra=extra), self.assertRaises(CatalogError):
                load(RESULTS.replace(end, extra + end))

    def test_wrong_namespace_cannot_shadow_real_containers(self):
        for name in ("results", "system", "definitions"):
            for prefix in ("", "x:", "d:"):
                tag = f"<r:{name}>"
                with self.subTest(name=name, prefix=prefix), self.assertRaises(CatalogError):
                    load(RESULTS.replace(tag, f"<{prefix}{name}/>" + tag))

    def test_result_rows_and_containers_cannot_hide_under_extensions(self):
        for extra in ("<r:oval_results/>", "<r:results/>", "<r:system/>", "<r:definitions/>", OTHER):
            with self.subTest(extra=extra), self.assertRaises(CatalogError):
                load(RESULTS + f"<x:extension>{extra}</x:extension>")

    def test_foreign_or_hidden_rows_are_never_silently_discarded(self):
        for extra in ("<x:entry/>", "<definition/>", "<d:definition/>", f"<x:wrapper>{OTHER}</x:wrapper>"):
            with self.subTest(extra=extra), self.assertRaises(CatalogError):
                load(RESULTS.replace(ROW, ROW + extra))
        for extra in (OTHER, f"<r:criteria>{OTHER}</r:criteria>"):
            with self.subTest(nested=extra), self.assertRaises(CatalogError):
                load(RESULTS.replace(ROW, ROW.replace("/>", f">{extra}</r:definition>")))

    def test_qualified_control_attributes_are_not_ignored(self):
        for attribute in ("definition_id", "version", "variable_instance", "result", "class"):
            with self.subTest(attribute=attribute), self.assertRaises(CatalogError):
                load(RESULTS.replace("/>", f' x:{attribute}="2"/>'))

    def test_instance_default_applies_only_when_absent(self):
        self.assertEqual(load(RESULTS)["results"][0]["instance"], "1")
        with self.assertRaises(CatalogError):
            load(RESULTS.replace("/>", ' variable_instance=""/>'))
        with self.assertRaises(CatalogError):
            load(RESULTS.replace(ROW, ROW + ROW.replace("/>", ' variable_instance="1"/>')))

    def test_rule_metadata_and_non_control_extensions_are_accepted(self):
        metadata = ('<d:oval_definitions><d:definitions><d:definition id="oval:example:def:1" '
                    'version="1" class="inventory"><d:metadata><d:title>Пример</d:title></d:metadata>'
                    '</d:definition></d:definitions></d:oval_definitions>')
        extended = ROW.replace("/>", ' xmlns:version="urn:example" x:note="extra">'
                                     '<x:detail><x:definition/></x:detail></r:definition>')
        second = ROW.replace("/>", ' variable_instance="2"/>')
        report = load(metadata + "<x:note/>" + RESULTS.replace(ROW, extended + second))
        self.assertEqual(report["total"], 2)
        self.assertEqual([(r["title"], r["class"], r["instance"]) for r in report["results"]],
                         [("Пример", "inventory", "1"), ("Пример", "inventory", "2")])
