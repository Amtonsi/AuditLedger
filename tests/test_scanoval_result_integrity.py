"""Synthetic OVAL Results only. No host data, collection or rule evaluation."""

from importlib import import_module
from io import BytesIO
from unittest import TestCase

from scripts.acceptance import replay_scanoval as archive


comparison = import_module("scripts.acceptance.compare-scanoval")
DEFINITION = '<definition definition_id="oval:demo:def:7" version="1" result="true"/>'
TEST = '<test test_id="oval:demo:tst:9" version="1" result="true">{}</test>'
ITEM = '<tested_item item_id="41" result="true"/>'


def read_results(definitions=DEFINITION, tests=""):
    xml = (f'<oval_results xmlns="{comparison.oval.NS["r"]}" xmlns:x="urn:fixture">'
           f"<results><system><definitions>{definitions}</definitions>"
           f"<tests>{tests}</tests></system></results></oval_results>")
    return comparison.indexed_results(BytesIO(xml.encode()))


def read_archive(definitions, tests):
    ns = archive.oval.NS
    xml = (f'<oval_results xmlns="{ns["r"]}" xmlns:x="urn:fixture">'
           f'<oval_definitions xmlns="{ns["d"]}"><definitions/></oval_definitions>'
           f"<results><system><definitions>{definitions}</definitions><tests>{tests}</tests>"
           f'<oval_system_characteristics xmlns="{ns["s"]}"><system_info/><collected_objects/>'
           "<system_data/></oval_system_characteristics></system></results></oval_results>")
    return archive.reference(BytesIO(xml.encode()))["definitions"]


class ResultIntegrityTests(TestCase):
    def test_both_readers_reject_foreign_row_fields_and_misplaced_items(self):
        valid = TEST.format(ITEM)
        for definition, test in (
            (DEFINITION.replace("/>", ' x:variable_instance="2"/>'), valid),
            (DEFINITION.replace("/>", ' x:class="inventory"/>'), valid),
            (DEFINITION.replace("/>", ' class="patch" x:class="inventory"/>'), valid),
            (DEFINITION, valid.replace("version=", 'x:variable_instance="2" version=')),
            (DEFINITION, valid.replace("result=", 'x:result="false" result=', 1)),
            (DEFINITION, valid.replace("item_id=", 'x:item_id="42" item_id=')),
            (DEFINITION, valid.replace("tested_item", "x:tested_item")),
            (DEFINITION, TEST.format(f"<extra>{ITEM}</extra>")),
            (DEFINITION, TEST.format(ITEM.replace('"41"', '" 41 "'))),
        ):
            for reader in (read_results, read_archive):
                with self.subTest(reader=reader.__name__, definition=definition, test=test), self.assertRaises(ValueError):
                    reader(definition, test)

    def test_both_readers_allow_explicit_classes_and_extension_attributes(self):
        definition = DEFINITION.replace("/>", ' class="inventory" x:note="ok" variable_instance="2"/>')
        for reader in (read_results, read_archive):
            with self.subTest(reader=reader.__name__):
                self.assertEqual(reader(definition, TEST.format(ITEM)), {("oval:demo:def:7", "1", "2"): "true"})

    def test_qualified_instance_must_not_fall_back_to_the_first_instance(self):
        ambiguous = DEFINITION.replace('version="1"', 'version="1" x:variable_instance="2"')
        with self.assertRaises(ValueError):
            read_results(ambiguous)

    def test_qualified_control_fields_cannot_shadow_an_unqualified_result(self):
        for field in ('definition_id="oval:demo:def:8"', 'version="2"', 'result="false"'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                read_results(DEFINITION.replace("/>", f" x:{field}/>"))
        for test in (
            TEST.replace("test_id=", 'x:test_id="oval:demo:tst:8" test_id=').format(""),
            TEST.replace("version=", 'x:variable_instance="2" version=').format(""),
            TEST.format(ITEM.replace("item_id=", 'x:item_id="42" item_id=')),
        ):
            with self.subTest(test=test), self.assertRaises(ValueError):
                read_results(tests=test)

    def test_duplicate_test_including_implicit_instance_is_invalid(self):
        first = TEST.format("")
        for status in ("true", "false"):
            second = first.replace('result="true"', f'variable_instance="1" result="{status}"')
            with self.subTest(status=status), self.assertRaises(ValueError):
                read_results(tests=first + second)

    def test_explicit_first_definition_is_not_a_second_instance(self):
        explicit = DEFINITION.replace("/>", ' variable_instance="1"/>')
        with self.assertRaises(ValueError):
            read_results(DEFINITION + explicit)

    def test_duplicate_item_is_invalid_even_when_a_row_agrees(self):
        for status in ("true", "false"):
            second = ITEM.replace('result="true"', f'result="{status}"')
            with self.subTest(status=status), self.assertRaises(ValueError):
                read_results(tests=TEST.format(ITEM + second))

    def test_invalid_test_or_item_cannot_be_ignored(self):
        for test in (
            TEST.replace("oval:demo:tst:9", "oval:demo:def:9").format(""),
            TEST.replace('version="1"', 'version="0"').format(""),
            TEST.replace('result="true"', 'result="invalid"').format(""),
            TEST.format(ITEM.replace('item_id="41"', 'item_id=""')),
            TEST.format(ITEM.replace('item_id="41"', 'item_id="  "')),
            TEST.format(ITEM + ITEM.replace('item_id="41"', 'item_id=" 41 "')),
            TEST.format(ITEM.replace('result="true"', 'result="invalid"')),
        ):
            with self.subTest(test=test), self.assertRaises(ValueError):
                read_results(tests=test)

    def test_item_scope_requires_a_direct_child_of_the_test(self):
        for item in (f"<extra>{ITEM}</extra>", ITEM.replace("<tested_item", "<x:tested_item")):
            with self.subTest(item=item), self.assertRaises(ValueError):
                read_results(tests=TEST.format(ITEM + item))
        with self.assertRaises(ValueError):
            read_results(DEFINITION.replace("/>", f">{ITEM}</definition>"))

    def test_distinct_revisions_and_instances_can_reuse_item_ids(self):
        first = TEST.format(ITEM)
        second = first.replace('version="1"', 'version="2"')
        third = first.replace('version="1"', 'version="1" variable_instance="2"')
        definitions = (DEFINITION.replace("/>", ' x:note="extra"/>')
                       + DEFINITION.replace('result="true"', 'variable_instance="2" result="unknown"'))
        self.assertEqual(read_results(definitions, first + second + third), {
            ("oval:demo:def:7", "1", "1"): "true",
            ("oval:demo:def:7", "1", "2"): "unknown",
        })

    def test_prefixes_on_elements_and_repeated_references_are_legal(self):
        criterion = '<criterion test_ref="oval:demo:tst:9" version="1" result="true"/>'
        row = (f'<r:definition xmlns:r="{comparison.oval.NS["r"]}" definition_id="oval:demo:def:7" '
               f'version="1" result="true"><criteria>{criterion * 2}</criteria></r:definition>')
        self.assertEqual(read_results(row, TEST.format(ITEM)), {("oval:demo:def:7", "1", "1"): "true"})
