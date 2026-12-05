import gc
import unittest
from unittest.mock import patch
from weakref import ref
from xml.etree.ElementTree import Element, SubElement, tostring

from auditledger import oval, oval_altex, oval_evaluator
from auditledger.oval_altex import ALT_DEF, ALT_FACTS, DEF, FIELD_DATATYPE, IND_DEF, IND_FACTS, SC, WIN_DEF, WIN_FACTS


def fixture(kind="nginxfile", field="value_of", expected="off", observed="off", flag="complete",
            version="1", operation="equals", datatype="string", facts_namespace=ALT_FACTS[0],
            definitions_namespace=ALT_DEF):
    definitions = Element(f"{DEF}oval_definitions")
    common = f"{{{oval.NS['c']}}}"
    generator = SubElement(definitions, f"{DEF}generator")
    SubElement(generator, f"{common}schema_version").text = "5.11.1"
    SubElement(generator, f"{common}timestamp").text = "2025-01-01T00:00:00Z"
    rules = SubElement(definitions, f"{DEF}definitions")
    definition = SubElement(rules, f"{DEF}definition", id="oval:fixture:def:1", version="1", **{"class": "vulnerability"})
    metadata = SubElement(definition, f"{DEF}metadata")
    SubElement(metadata, f"{DEF}title").text = "Настройка конфигурации"
    SubElement(metadata, f"{DEF}reference", source="CVE", ref_id="CVE-2099-0001")
    SubElement(metadata, f"{DEF}description").text = "Учебная проверка состояния параметра."
    criteria = SubElement(definition, f"{DEF}criteria", operator="AND")
    SubElement(criteria, f"{DEF}criterion", test_ref="oval:fixture:tst:1", comment="Параметр в снимке")
    tests = SubElement(definitions, f"{DEF}tests")
    ns = definitions_namespace
    test = SubElement(tests, f"{ns}{kind}_test", id="oval:fixture:tst:1", version="1", check="all",
                      comment="Сравнение со снимком")
    SubElement(test, f"{ns}object", object_ref="oval:fixture:obj:1")
    SubElement(test, f"{ns}state", state_ref="oval:fixture:ste:1")
    objects = SubElement(definitions, f"{DEF}objects")
    obj = SubElement(objects, f"{ns}{kind}_object", id="oval:fixture:obj:1", version="1")
    if kind in ("nginxfile", "apachefile", "phpfile"):
        SubElement(obj, f"{ALT_DEF}filepath").text = "/etc/example.conf"
        if kind == "phpfile":
            SubElement(obj, f"{ALT_DEF}pattern", operation="pattern match").text = "mode=(.*)"
            SubElement(obj, f"{ALT_DEF}instance", datatype="int").text = "1"
        else:
            SubElement(obj, f"{ALT_DEF}xpath").text = "/configuration/mode/text()"
    if kind in ("section", "terminallinesection"):
        SubElement(obj, f"{ALT_DEF}section_command").text = "example-section"
    if kind == "file":
        SubElement(obj, f"{WIN_DEF}filepath").text = r"C:\Program Files\Example\example.dll"
    if kind == "registry":
        SubElement(obj, f"{WIN_DEF}hive").text = "HKEY_LOCAL_MACHINE"
        SubElement(obj, f"{WIN_DEF}key").text = r"SOFTWARE\Example"
        SubElement(obj, f"{WIN_DEF}name").text = "Enabled"
    if kind == "process58":
        SubElement(obj, f"{WIN_DEF}command_line").text = r"C:\Program Files\Example\example.exe"
        SubElement(obj, f"{WIN_DEF}pid", datatype="int").text = "123"
    if kind == "volume":
        SubElement(obj, f"{WIN_DEF}rootpath").text = "C:\\"
    if kind == "filehash58":
        SubElement(obj, f"{IND_DEF}filepath").text = r"C:\Program Files\Example\example.dll"
        SubElement(obj, f"{IND_DEF}hash_type").text = "SHA-256"
    if kind == "environmentvariable":
        SubElement(obj, f"{IND_DEF}name").text = "EXAMPLE_MODE"
    if kind == "wmi57":
        SubElement(obj, f"{WIN_DEF}namespace").text = r"root\cimv2"
        SubElement(obj, f"{WIN_DEF}wql").text = "SELECT Caption FROM Win32_OperatingSystem"
    states = SubElement(definitions, f"{DEF}states")
    state = SubElement(states, f"{ns}{kind}_state", id="oval:fixture:ste:1", version="1")
    datatype = datatype or FIELD_DATATYPE.get(field)
    attrs = {"datatype": datatype} if datatype is not None else {}
    SubElement(state, f"{ns}{field}", operation=operation, **attrs).text = expected

    facts = Element(f"{SC}oval_system_characteristics")
    generator = SubElement(facts, f"{SC}generator")
    SubElement(generator, f"{common}schema_version").text = "5.11.1"
    SubElement(generator, f"{common}timestamp").text = "2025-01-01T00:00:00Z"
    info = SubElement(facts, f"{SC}system_info")
    SubElement(info, f"{SC}os_name").text = "Linux" if ns == ALT_DEF else "Windows"
    SubElement(info, f"{SC}os_version").text = "test"
    SubElement(info, f"{SC}architecture").text = "x86_64"
    SubElement(info, f"{SC}primary_host_name").text = "example.test"
    SubElement(info, f"{SC}interfaces")
    collected = SubElement(facts, f"{SC}collected_objects")
    found = SubElement(collected, f"{SC}object", id="oval:fixture:obj:1", version=version, flag=flag)
    if flag == "complete":
        SubElement(found, f"{SC}reference", item_ref="1")
    system_data = SubElement(facts, f"{SC}system_data")
    item_kind = {"process58": "process", "textfilecontent54": "textfilecontent"}.get(kind, kind)
    item = SubElement(system_data, f"{facts_namespace}{item_kind}_item", id="1", status="exists")
    if observed is not None:
        SubElement(item, f"{facts_namespace}{field}", **attrs).text = observed
    return facts, definitions


def evaluate(facts, definitions, **options):
    _, report = oval_evaluator.evaluate(tostring(facts), tostring(definitions), **options)
    return report


class AltexTests(unittest.TestCase):
    def test_completed_evaluation_releases_its_xml_without_waiting_for_cyclic_gc(self):
        facts, rules = fixture()
        instances = []
        evaluation = oval_altex.Evaluation

        def track(*args):
            engine = evaluation(*args)
            instances.append(ref(engine))
            return engine

        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            with patch.object(oval_altex, "Evaluation", side_effect=track):
                self.assertEqual(evaluate(facts, rules)["counts"], {"true": 1})
            self.assertEqual(len(instances), 1)
            self.assertIsNone(instances[0]())
        finally:
            if gc_was_enabled:
                gc.enable()

    def test_saved_cmdlet_output_matches_fields_from_each_record(self):
        facts, rules = fixture("cmdlet", "value", None, None, datatype="record",
                               definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        state = rules.find(f"{DEF}states")[0][0]
        state.set("entity_check", "at least one")
        SubElement(state, f"{DEF}field", name="name", operation="pattern match").text = r"^Example\.App$"
        SubElement(state, f"{DEF}field", name="version", datatype="version", operation="less than").text = "2.0"
        item = facts.find(f"{SC}system_data")[0]
        for name, version in (("Example.App", "2.5"), ("Example.Other", "1.5")):
            record = SubElement(item, f"{WIN_FACTS}value", datatype="record")
            SubElement(record, f"{SC}field", name="name").text = name
            SubElement(record, f"{SC}field", name="version").text = version
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"false": 1})
        item[0][1].text = "1.5"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})
        facts.find(f"{SC}collected_objects")[0].set("flag", "not collected")
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"unknown": 1})

    def test_registry_key_pattern_matches_existing_key_without_value(self):
        facts, rules = fixture("registry", "key", r"^SOFTWARE\\Example$", r"SOFTWARE\Different",
                               operation="pattern match", definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"false": 1})
        item = facts.find(f"{SC}system_data")[0]
        item[0].text = r"SOFTWARE\Example"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})

    def test_defender_platform_version_alias_requires_the_exact_selected_property(self):
        facts, rules = fixture("cmdlet", "value", None, None, datatype="record",
                               definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        state = rules.find(f"{DEF}states")[0][0]
        SubElement(state, f"{DEF}field", name="version", datatype="version", operation="less than").text = "4.18.23110.3"
        item = facts.find(f"{SC}system_data")[0]
        SubElement(item, f"{WIN_FACTS}verb").text = "Get"
        SubElement(item, f"{WIN_FACTS}noun").text = "MpComputerStatus"
        select = SubElement(item, f"{WIN_FACTS}select", datatype="record")
        property_name = SubElement(select, f"{SC}field", name="property")
        property_name.text = "AMProductVersion"
        record = SubElement(item, f"{WIN_FACTS}value", datatype="record")
        observed = SubElement(record, f"{SC}field", name="amproductversion")
        observed.text = "4.18.26100.4"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"false": 1})
        observed.text = "4.18.22000.1"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})
        property_name.text = "AMEngineVersion"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"error": 1})

    def test_saved_wmi_record_resolves_literal_pattern_variable(self):
        facts, rules = fixture("wmi57", "result", None, None, datatype="record",
                               definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        constant_id, pattern_id = "oval:fixture:var:1", "oval:fixture:var:2"
        state = rules.find(f"{DEF}states")[0][0]
        SubElement(state, f"{DEF}field", name="name", operation="pattern match",
                   var_ref=pattern_id, var_check="at least one")
        variables = SubElement(rules, f"{DEF}variables")
        constants = SubElement(variables, f"{DEF}constant_variable", id=constant_id, version="1", datatype="string")
        SubElement(constants, f"{DEF}value").text = "One"
        SubElement(constants, f"{DEF}value").text = "Two"
        pattern = SubElement(variables, f"{DEF}local_variable", id=pattern_id, version="1", datatype="string")
        concat = SubElement(pattern, f"{DEF}concat")
        SubElement(concat, f"{DEF}literal_component").text = "^"
        dependent = SubElement(concat, f"{DEF}variable_component", var_ref=constant_id)
        SubElement(concat, f"{DEF}literal_component").text = "$"
        item = facts.find(f"{SC}system_data")[0]
        record = SubElement(item, f"{WIN_FACTS}result", datatype="record")
        observed = SubElement(record, f"{SC}field", name="name")
        observed.text = "Other"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"false": 1})
        observed.text = "Two"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})
        dependent.set("var_ref", pattern_id)
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"not evaluated": 1})

    def test_windows_absence_with_explicit_negative_items(self):
        facts, rules = fixture("file", "version", "2.0", flag="does not exist",
                               definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        recorded = facts.find(f"{SC}collected_objects")[0]
        item = facts.find(f"{SC}system_data")[0]
        item.set("status", "does not exist")
        SubElement(recorded, f"{SC}reference", item_ref="1")
        test = rules.find(f"{DEF}tests")[0]
        for check, expected in (("at_least_one_exists", "false"), ("all_exist", "false"), ("none_exist", "true")):
            with self.subTest(check=check):
                test.set("check_existence", check)
                self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {expected: 1})

        for status in ("exists", "error", "not collected"):
            with self.subTest(status=status):
                item.set("status", status)
                self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"unknown": 1})
        item.set("status", "does not exist")
        SubElement(recorded, f"{SC}reference", item_ref="2")
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"unknown": 1})

    def test_windows_file_state_applies_only_to_existing_items(self):
        facts, rules = fixture("file", "version", "8.0.50727.7000", "8.0.50727.7051",
                               operation="greater than or equal", datatype="version",
                               definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        test = rules.find(f"{DEF}tests")[0]
        test.set("check_existence", "at_least_one_exists")
        recorded = facts.find(f"{SC}collected_objects")[0]
        system_data = facts.find(f"{SC}system_data")
        SubElement(system_data, f"{WIN_FACTS}file_item", id="2", status="does not exist")
        SubElement(recorded, f"{SC}reference", item_ref="2")

        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})
        test.set("check_existence", "all_exist")
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"false": 1})

    def test_windows_registry_dword_can_match_an_oval_string_state(self):
        facts, rules = fixture("registry", "value", "533325", "533325", definitions_namespace=WIN_DEF,
                               facts_namespace=WIN_FACTS)
        item = facts.find(f"{SC}system_data")[0]
        item.find(f"{WIN_FACTS}value").set("datatype", "int")
        SubElement(item, f"{WIN_FACTS}type").text = "reg_dword"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})

    def test_windows_file_uses_unique_recorded_variable_binding(self):
        facts, rules = fixture("file", "version", "2.0", "1.9", operation="less than", datatype="version",
                               definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        rules.find(f"{DEF}objects")[0][0].set("var_ref", "oval:fixture:var:1")
        collected = facts.find(f"{SC}collected_objects")
        SubElement(collected[0], f"{SC}variable_value", variable_id="oval:fixture:var:1").text = r"C:\Example.dll"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})
        SubElement(collected, f"{SC}object", id="oval:fixture:obj:1", version="1", flag="does not exist",
                   variable_instance="2")
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"not evaluated": 1})

    def test_supported_entities_and_both_characteristics_namespaces(self):
        cases = (("phpfile", "subexpression"), ("apachefile", "value_of"), ("nginxfile", "value_of"),
                 ("section", "config_line"), ("terminallinesection", "access_class_in"), ("hostinfo", "domain_name"))
        with patch.object(oval_evaluator, "openscap_results") as external:
            for (kind, field), namespace in zip(cases, ALT_FACTS * 3):
                with self.subTest(kind=kind):
                    result = evaluate(*fixture(kind, field, "example", "example", facts_namespace=namespace))
                    self.assertEqual(result["engine"], "AuditLedger ALTEX")
                    self.assertEqual(result["evaluation"]["mode"], "altex-recorded")
                    self.assertEqual(result["counts"], {"true": 1})
                    self.assertEqual(result["results"][0]["tests"][0]["reason"], "comparison")
                    self.assertEqual(result["results"][0]["references"], ["CVE-2099-0001"])
            external.assert_not_called()

    def test_command_missing_partial_incompatible_and_error_results(self):
        samples = [
            ({"kind": "shellcmd"}, "not evaluated", "command"),
            ({"kind": "custom"}, "not evaluated", "unsupported"),
            ({"operation": "pattern match"}, "not evaluated", "unsupported"),
            ({"observed": None}, "unknown", "comparison"),
            ({"flag": "incomplete"}, "unknown", "collection"),
            ({"flag": "not applicable"}, "not applicable", "collection"),
            ({"flag": "error"}, "error", "collection"),
            ({"version": "2"}, "unknown", "object_missing"),
            ({"flag": "does not exist"}, "false", "collection"),
            ({"observed": "on"}, "false", "comparison"),
            ({"expected": "10", "observed": "20", "operation": "greater than", "datatype": "int"},
             "true", "comparison"),
        ]
        for options, status, reason in samples:
            with self.subTest(options=options):
                result = evaluate(*fixture(**options))
                self.assertEqual(result["counts"], {status: 1})
                self.assertEqual(result["results"][0]["tests"][0]["reason"], reason)
        facts, rules = fixture(flag="does not exist")
        rules.find(f"{DEF}tests")[0].set("check_existence", "none_exist")
        self.assertEqual(evaluate(facts, rules)["counts"], {"true": 1})

    def test_skip_standard_criterion_without_treating_it_as_false(self):
        facts, definitions = fixture()
        criteria = definitions.find(f"{DEF}definitions")[0].find(f"{DEF}criteria")
        SubElement(criteria, f"{DEF}criterion", test_ref="oval:fixture:tst:2")
        SubElement(definitions.find(f"{DEF}tests"), f"{IND_DEF}sql57_test",
                   id="oval:fixture:tst:2")
        result = evaluate(facts, definitions)
        self.assertEqual(result["counts"], {"not evaluated": 1})
        self.assertEqual(result["results"][0]["tests"][1]["reason"], "standard_oval")
        criteria.set("operator", "OR")
        self.assertEqual(evaluate(facts, definitions)["counts"], {"true": 1})
        criteria[0].set("applicability_check", "true")
        self.assertEqual(evaluate(facts, definitions)["counts"], {"not evaluated": 1})

    def test_recorded_registry_version_pattern(self):
        for observed, pattern, expected in [
            ("2.3", r"(?=^2\.)^2\.[0-4]$", "true"),
            ("2.8", r"(?=^2\.)^2\.[0-4]$", "false"),
            ("2.3", "[", "not evaluated"),
        ]:
            with self.subTest(observed=observed, pattern=pattern):
                result = evaluate(*fixture("registry", "value", pattern, observed, operation="pattern match",
                                           definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS))
                self.assertEqual(result["counts"], {expected: 1})

    def test_recorded_text_capture(self):
        result = evaluate(*fixture("textfilecontent54", "subexpression", "^4[.]1$", "4.1",
                                   operation="pattern match", definitions_namespace=IND_DEF,
                                   facts_namespace=IND_FACTS), platform="windows")
        self.assertEqual(result["counts"], {"true": 1})
        facts, definitions = fixture("textfilecontent54", "subexpression", "4.2", "4.1", datatype="version",
                                     operation="less than", definitions_namespace=IND_DEF,
                                     facts_namespace=IND_FACTS)
        facts.find(f"{SC}system_data")[0].find(f"{IND_FACTS}subexpression").attrib.pop("datatype", None)
        self.assertEqual(evaluate(facts, definitions, platform="windows")["counts"], {"true": 1})

    def test_recorded_oval_variable_version_requires_the_matching_variable(self):
        facts, rules = fixture("variable", "value", "10.0.19045.3000", "10.0.19045.2006", datatype="version",
                               operation="less than", definitions_namespace=IND_DEF, facts_namespace=IND_FACTS)
        obj = rules.find(f"{DEF}objects")[0]
        variable = "oval:fixture:var:1"
        SubElement(obj, f"{IND_DEF}var_ref").text = variable
        recorded = facts.find(f"{SC}collected_objects")[0]
        SubElement(recorded, f"{SC}variable_value", variable_id=variable).text = "10.0.19045.2006"
        item = facts.find(f"{SC}system_data")[0]
        SubElement(item, f"{IND_FACTS}var_ref").text = variable
        item.find(f"{IND_FACTS}value").attrib.pop("datatype", None)
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"true": 1})
        item.find(f"{IND_FACTS}var_ref").text = "oval:fixture:var:2"
        self.assertEqual(evaluate(facts, rules, platform="windows")["counts"], {"unknown": 1})

    def test_oval_logical_tables_and_incomplete_altex_stripping(self):
        self.assertEqual(oval_altex.join_outcomes(["false", "error"], "AND"), "false")
        self.assertEqual(oval_altex.join_outcomes(["true", "unknown"], "OR"), "true")
        self.assertEqual(oval_altex.join_outcomes(["true", "true", "unknown"], "ONE"), "false")
        self.assertEqual(oval_altex.join_outcomes(["true", "false", "not applicable"], "XOR"), "true")
        self.assertEqual(oval_altex.join_outcomes(["true", "false", "unknown"], "XOR"), "unknown")
        facts, _ = fixture()
        self.assertTrue(oval_altex.remove_custom_items(facts))
        self.assertFalse(list(facts.find(f"{SC}system_data")))
        self.assertFalse(list(facts.find(f"{SC}collected_objects")))

    def test_windows_registry_versions_and_os_family_from_snapshot(self):
        with patch.object(oval_evaluator.shutil, "which", return_value=None), \
                patch.object(oval_evaluator, "openscap_results") as external:
            registry = fixture("registry", "value", "disabled", "disabled", definitions_namespace=WIN_DEF,
                               facts_namespace=WIN_FACTS)
            report = evaluate(*registry)
            self.assertEqual(report["counts"], {"true": 1})
            self.assertEqual(report["engine"], "AuditLedger Windows OVAL")
            self.assertEqual(report["evaluation"]["mode"], "windows-recorded")
            self.assertEqual(report["results"][0]["tests"][0]["reason"], "comparison")

            for expected, observed, op, status in (
                ("3.10", "3.9.7", "less than", "true"),
                ("3.1.0", "3-1", "equals", "true"),
                ("3.9", "3.10", "less than", "false"),
                ("3.10", "invalid version", "less than", "unknown"),
            ):
                with self.subTest(expected=expected, observed=observed, operator=op):
                    inputs = fixture("file", "version", expected, observed, operation=op, datatype=None,
                                     definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
                    self.assertEqual(evaluate(*inputs)["counts"], {status: 1})

            facts, definitions = fixture("family", "family", "windows", "windows", datatype=None,
                                         definitions_namespace=IND_DEF, facts_namespace=IND_FACTS)
            self.assertEqual(evaluate(facts, definitions, platform="windows")["counts"], {"true": 1})
            external.assert_not_called()

    def test_windows_additional_probes_only_compare_recorded_values(self):
        cases = (
            ("process58", "pid", "123", WIN_DEF, WIN_FACTS),
            ("passwordpolicy", "password_complexity", "true", WIN_DEF, WIN_FACTS),
            ("lockoutpolicy", "lockout_threshold", "5", WIN_DEF, WIN_FACTS),
            ("volume", "file_supports_encryption", "true", WIN_DEF, WIN_FACTS),
            ("filehash58", "hash", "a" * 64, IND_DEF, IND_FACTS),
            ("environmentvariable", "value", "on", IND_DEF, IND_FACTS),
        )
        with patch.object(oval_evaluator.shutil, "which", return_value=None), \
                patch.object(oval_evaluator, "openscap_results") as external:
            for kind, field, value, definitions_ns, facts_ns in cases:
                with self.subTest(kind=kind):
                    inputs = fixture(kind, field, value, value, datatype=None, definitions_namespace=definitions_ns,
                                     facts_namespace=facts_ns)
                    self.assertEqual(evaluate(*inputs, platform="windows")["counts"], {"true": 1})
            facts, definitions = fixture("wmi57", "result", "", "", datatype="record",
                                         definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
            state = definitions.find(f"{DEF}states")[0][0]
            record = facts.find(f"{SC}system_data")[0][0]
            SubElement(state, f"{DEF}field", name="caption").text = "Example Windows"
            SubElement(record, f"{SC}field", name="caption").text = "Example Windows"
            self.assertEqual(evaluate(facts, definitions)["counts"], {"true": 1})
            record[0].set("name", "manufacturer")
            self.assertEqual(evaluate(facts, definitions)["counts"], {"error": 1})
            external.assert_not_called()
