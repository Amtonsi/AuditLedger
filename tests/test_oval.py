import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from auditledger import node_sources, oval, oval_compare
from auditledger.sources.base import CatalogError


OVAL_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5"
  xmlns:d="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5"
  xmlns:s="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5">
  <generator><c:product_name>Example OVAL Reader</c:product_name>
    <c:schema_version>5.11.2</c:schema_version><c:timestamp>2025-01-01T00:00:00Z</c:timestamp></generator>
  <d:oval_definitions><d:definitions>
    <d:definition id="oval:example:def:1" version="3" class="vulnerability"><d:metadata>
      <d:title>Illustrative device advisory</d:title><d:reference source="CVE" ref_id="CVE-2099-0001"/>
    </d:metadata></d:definition>
    <d:definition id="oval:example:def:7" version="1" class="patch"/>
  </d:definitions></d:oval_definitions>
  <results><system><definitions>
    <definition definition_id="oval:example:def:1" version="3" result="true">
      <criteria><criteria><criterion test_ref="oval:example:tst:1" result="true"/></criteria></criteria>
    </definition>
    <definition definition_id="oval:example:def:2" version="1" class="vulnerability" result="false"/>
    <definition definition_id="oval:example:def:3" version="1" class="vulnerability" result="unknown"/>
    <definition definition_id="oval:example:def:4" version="1" class="vulnerability" result="error"/>
    <definition definition_id="oval:example:def:5" version="1" class="vulnerability" result="not evaluated"/>
    <definition definition_id="oval:example:def:6" version="1" class="vulnerability" result="not applicable"/>
    <definition definition_id="oval:example:def:7" version="1" result="true"/>
    <definition definition_id="oval:example:def:8" version="1" result="true"/>
  </definitions>
  <s:oval_system_characteristics><s:system_info><s:os_name>Test Windows</s:os_name>
    <s:primary_host_name>windows-lab.example</s:primary_host_name>
  </s:system_info></s:oval_system_characteristics>
  </system></results>
</oval_results>"""


class OvalTests(unittest.TestCase):
    def test_unknown_explanations_preserve_the_underlying_xml_reason(self):
        from datetime import datetime, timezone

        from jinja2 import Environment, FileSystemLoader

        from auditledger import oval_export

        criteria = [{"id": f"oval:fixture:tst:{i}", "result": result, "reason": reason}
                    for i, (result, reason) in enumerate((
                        ("unknown", "comparison"), ("unknown", "object_missing"),
                        ("unknown", "collection"), ("false", "comparison")), 1)]
        report = oval_export.report_context({
            "id": "r", "asset": "example", "platform": "windows", "source_name": "Fixture",
            "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc), "input_sha256": "a" * 64,
            "report": {"total": 1, "counts": {"unknown": 1}, "results": [{
                "id": "oval:fixture:def:1", "class": "vulnerability", "version": "1",
                "instance": "1", "result": "unknown", "title": "Example", "references": [], "tests": criteria,
            }]},
        })
        env = Environment(loader=FileSystemLoader(Path(oval.__file__).parent / "templates"), autoescape=True)
        html = env.get_template("node_report_export.html").render(**report)
        with patch.object(oval_export, "pdf_font", return_value="Helvetica"):
            pdf_text = " ".join(p.getPlainText() for p in oval_export.pdf_story(report)
                                if hasattr(p, "getPlainText"))
        for text in (html, pdf_text):
            for phrase in ("Для сравнения не хватило данных.", "Отсутствие объекта на узле не подтверждено.",
                           "Статус сбора не позволяет сделать вывод.", "Сравнение со значением из снимка"):
                self.assertEqual(text.count(phrase), 1, phrase)
        xml = oval_export.render_xml(report)
        self.assertIn(b'reason="comparison"', xml)
        self.assertNotIn(b'unknown.comparison', xml)

    def test_comparison_does_not_mark_a_fix_when_definitions_changed(self):
        before = oval.parse(OVAL_XML)
        after = oval.parse(OVAL_XML.replace(b'version="3" result="true"', b'version="3" result="false"'))
        before["evaluation"] = {"definitions_sha256": "a" * 64}
        after["evaluation"] = {"definitions_sha256": "b" * 64}
        rows, counts = oval_compare.compare(before, after)
        finding = next(row for row in rows if row["id"] == "oval:example:def:1")
        self.assertEqual((finding["status"], finding["reason"]), ("inconclusive", "catalogs"))
        self.assertEqual(counts["resolved"], 0)

    def test_reassessing_the_same_facts_cannot_confirm_a_change_on_the_node(self):
        previous = oval.parse(OVAL_XML)
        current = oval.parse(OVAL_XML.replace(b'version="3" result="true"', b'version="3" result="false"'))
        previous["evaluation"] = {"facts_sha256": "ab" * 32, "definitions_sha256": "c" * 64}
        current["evaluation"] = {"facts_sha256": "AB" * 32, "definitions_sha256": "c" * 64}
        for targeted in (False, True):
            if targeted:
                current["evaluation"].update(mode="windows-targeted", targeted={"evidence_sha256": "d" * 64})
            for old, new in ((previous, current), (current, previous)):
                with self.subTest(targeted=targeted, before=old["results"][0]["result"]):
                    rows, counts = oval_compare.compare(old, new)
                    first = next(item for item in rows if item["id"] == "oval:example:def:1")
                    self.assertEqual((first["status"], first["reason"]), ("inconclusive", "same_snapshot"))
                    self.assertIn("сним", oval_compare.REASONS[first["reason"]])
                    self.assertEqual(counts["resolved"] + counts["introduced"], 0)
                    self.assertEqual(counts["clear"], 1)
        current["evaluation"]["definitions_sha256"] = "d" * 64
        rows, _ = oval_compare.compare(previous, current)
        self.assertEqual(next(item for item in rows if item["id"] == "oval:example:def:1")["reason"], "catalogs")

    def test_comparison_preserves_rule_versions_instances_and_unknowns(self):
        before = oval.parse(OVAL_XML)
        rows = before["results"]
        after = {"results": [
            {**rows[0], "result": "false"},
            {**rows[1], "result": "true"},
            {**rows[2], "result": "true"},
            {**rows[3], "result": "false", "version": "2"},
            {**rows[4], "result": "false", "instance": "2"},
            rows[5],
        ]}
        differences, counts = oval_compare.compare(before, after)
        self.assertEqual(counts, {"introduced": 1, "resolved": 1, "inconclusive": 4, "not_applicable": 1})
        first = next(item for item in differences if item["id"] == "oval:example:def:1")
        self.assertEqual(first["references"], ["CVE-2099-0001"])
        self.assertEqual(first["status"], "resolved")
        changed = next(item for item in differences if item["id"] == "oval:example:def:4")
        self.assertEqual((changed["before"]["version"], changed["after"]["version"], changed["reason"]),
                         ("1", "2", "version"))
        instances = [item for item in differences if item["id"] == "oval:example:def:5"]
        self.assertEqual({(item["instance"], item["reason"]) for item in instances}, {("1", "missing"), ("2", "missing")})

    def test_vulnerability_class_and_six_distinct_results(self):
        result = oval.parse(OVAL_XML)
        self.assertEqual(result["host"], "windows-lab.example")
        self.assertEqual(result["total"], 8)
        self.assertEqual(result["counts"], {key: 1 for key in [*oval.RESULT_LABELS, "unclassified", "non_vulnerability"]})
        first = result["results"][0]
        self.assertEqual(first["id"], "oval:example:def:1")
        self.assertEqual(first["version"], "3")
        self.assertEqual(first["references"], ["CVE-2099-0001"])
        self.assertEqual(first["tests"], [{"id": "oval:example:tst:1", "result": "true"}])

    def test_inventory_and_unclassified_rows_survive_without_counting_as_findings(self):
        control = b'<definition definition_id="oval:example:def:9" version="5" class="inventory" result="true"/>'
        repeated = control.replace(b'result="true"', b'variable_instance="560" result="false"')
        raw = OVAL_XML.replace(b"</definitions>", control + repeated + b"</definitions>")
        before = oval.parse(raw)
        rows = before["results"]
        self.assertEqual(len(rows) + len(before["policy_results"]), before["total"])
        self.assertEqual([(row["class"], row["instance"], row["result"]) for row in rows[-3:]],
                         [("unclassified", "1", "true"), ("inventory", "1", "true"), ("inventory", "560", "false")])
        self.assertEqual(before["counts"]["true"], 1)
        self.assertEqual(before["counts"]["non_vulnerability"], 3)
        after = oval.parse(raw.replace(control, control.replace(b'true', b'false')))
        differences, counts = oval_compare.compare(before, after)
        self.assertEqual(counts["resolved"], 0)
        self.assertEqual(len(differences), 6)

    def test_comparison_uses_fact_times_for_reassessed_snapshots(self):
        baseline = oval.parse(OVAL_XML)
        current = oval.parse(OVAL_XML.replace(b'version="3" result="true"', b'version="3" result="false"'))
        baseline.update(completed_at="2025-01-02T00:00:00Z",
                        evaluation={"facts_at": "2025-01-01T10:00:00+08:00", "facts_sha256": "a" * 64})
        current.update(completed_at="2025-01-03T00:00:00Z",
                       evaluation={"facts_at": "2025-01-01T01:00:00Z", "facts_sha256": "b" * 64})
        rows, counts = oval_compare.compare(baseline, current)
        self.assertEqual(counts["resolved"], 0)
        first = next(item for item in rows if item["id"] == "oval:example:def:1")
        self.assertEqual((first["status"], first["reason"]), ("inconclusive", "chronology"))
        current["evaluation"]["facts_at"] = "2025-01-01T03:00:00Z"
        _, counts = oval_compare.compare(baseline, current)
        self.assertEqual(counts["resolved"], 1)

    def test_rejects_invalid_or_ambiguous_xml(self):
        for data in (
            OVAL_XML.replace(b"<oval_results ", b'<!DOCTYPE oval_results SYSTEM "file:///outside"><oval_results '),
            OVAL_XML.replace(b"<results><system>", b"<results><system/><system>"),
            OVAL_XML.replace(b'def:3" version', b'def:2" version'),
            OVAL_XML.replace(b'class="patch"', b'class="compliance"').replace(b'def:7" version="1" result=', b'def:7" version="1" class="patch" result='),
            OVAL_XML.replace(b'result="false"', b'result="different"'),
        ):
            with self.subTest(data=data[:90]), self.assertRaises(CatalogError):
                oval.parse(data)


class NodeSourceTests(unittest.TestCase):
    def test_manifest_range_and_bounded_file_read(self):
        project, other = uuid4(), uuid4()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report, manifest = root / "results.xml", root / "sources.json"
            report.write_bytes(OVAL_XML)
            def profile(asset, suffix, project_id=project):
                return {"id": suffix, "project_id": str(project_id), "name": suffix, "asset": asset,
                        "format": "oval-results", "path": str(report), "platform": "windows"}
            profiles = [profile("192.0.2.15", "inside"), profile("192.0.2.20", "boundary"),
                        profile("198.51.100.10", "outside"), profile("2001:db8:2::10", "ipv6"),
                        profile("192.0.2.17", "foreign", other), profile("node.test", "label")]
            manifest.write_text(json.dumps({"sources": profiles}), encoding="utf-8")
            with patch.dict(os.environ, {"AUDIT_NODE_SOURCES_FILE": str(manifest)}):
                sources, warnings = node_sources.discover_for(project)
                self.assertEqual(warnings, [])
                self.assertEqual([item.id for item in node_sources.select_range(sources, "192.0.2.15–192.0.2.20")],
                                 ["inside", "boundary"])
                self.assertEqual([item.id for item in node_sources.select_range(sources, "2001:db8:2::/64")], ["ipv6"])
                self.assertEqual(node_sources.read_export(sources[0], len(OVAL_XML)), OVAL_XML)
                with self.assertRaises(node_sources.SourceError) as oversized:
                    node_sources.read_export(sources[0], len(OVAL_XML) - 1)
                self.assertEqual(oversized.exception.status, 422)
                for scope in ("192.0.2.20-192.0.2.15", "192.0.2.15-2001:db8::2", "host.test", "192.0.2.1/24"):
                    with self.subTest(scope=scope), self.assertRaises(node_sources.SourceError):
                        node_sources.select_range(sources, scope)
                manifest.write_text(json.dumps({"sources": profiles + profiles[:1]}), encoding="utf-8")
                with self.assertRaises(node_sources.SourceError):
                    node_sources.discover_for(project)


SYSCHAR = b"""<oval_system_characteristics xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5">
<system_info><os_name>Linux</os_name><primary_host_name>lab.example</primary_host_name>
<interfaces><interface><interface_name>eth0</interface_name><ip_address>192.0.2.25</ip_address>
<ipv6_address>2001:db8::25</ipv6_address></interface></interfaces></system_info>
</oval_system_characteristics>"""
RULES = b'<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"/>'


class FleetOvalTests(unittest.TestCase):
    def test_discovers_published_host_addresses_and_reports_collection_failure(self):
        from auditledger import fleet_publish

        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            feeds = base / "reports"
            feeds.mkdir()
            evidence = base / "facts.xml"
            evidence.write_bytes(SYSCHAR)
            published = fleet_publish.publish(evidence, feeds, "linux", "oval-syschar")
            self.assertEqual([path.name for path in published],
                             ["v4-192.0.2.25.linux.oval-syschar.xml",
                              "v6-20010db8000000000000000000000025.linux.oval-syschar.xml"])
            with self.assertRaises(CatalogError):
                fleet_publish.publish(evidence, feeds, "linux", "oval-syschar", address="192.0.2.30")
            (feeds / "v4-127.0.0.1.windows.oval-results.xml").write_bytes(OVAL_XML)
            (feeds / "unrelated.oval-results.xml").write_bytes(OVAL_XML)
            rules = base / "rules.xml"
            rules.write_bytes(RULES)
            project = uuid4()
            manifest = base / "manifest.json"
            common = {"project_id": str(project)}
            manifest.write_text(json.dumps({"collections": [
                {**common, "id": "fleet", "name": "Domain fleet", "path": str(feeds),
                 "definitions": {"linux": str(rules)}},
                {**common, "id": "unavailable", "name": "Missing files", "path": str(base / "missing")},
            ]}), encoding="utf-8")
            with patch.dict(os.environ, {"AUDIT_NODE_SOURCES_FILE": str(manifest)}):
                sources, warnings = node_sources.discover_for(project)
                self.assertEqual([item.asset for item in sources], ["192.0.2.25", "2001:db8::25"])
                self.assertEqual(len(warnings), 1)
                self.assertIn("Missing files", warnings[0])
                self.assertEqual(sources[0].definitions, str(rules))
                self.assertEqual(node_sources.read_export(sources[0], len(SYSCHAR)), SYSCHAR)
                self.assertEqual(node_sources.discover_for(uuid4()), ([], []))

    def test_offline_evaluator_uses_characteristics_and_records_both_hashes(self):
        from subprocess import CompletedProcess
        from auditledger import oval_evaluator
        from auditledger.model import sha256

        def evaluate(args, **kwargs):
            from xml.etree.ElementTree import fromstring

            self.assertEqual(args[1:4], ["oval", "analyse", "--directives"])
            self.assertEqual(args[5], "--results")
            directives = fromstring(Path(args[4]).read_bytes())[1]
            self.assertEqual(directives.get("include_source_definitions"), "false")
            self.assertEqual([item.get("reported") for item in directives], ["true"] * 6)
            self.assertEqual([item.get("content") for item in directives], ["full"] + ["thin"] * 5)
            self.assertEqual(Path(args[7]).read_bytes(), RULES)
            self.assertEqual(Path(args[8]).read_bytes(), SYSCHAR)
            self.assertEqual(kwargs["timeout"], oval_evaluator.TIMEOUT)
            Path(args[6]).write_bytes(OVAL_XML)
            return CompletedProcess(args, 0)

        with patch.object(oval_evaluator.shutil, "which", return_value="/usr/bin/oscap"), \
                patch.object(oval_evaluator.subprocess, "run", side_effect=evaluate) as invoke:
            generated, report = oval_evaluator.evaluate(SYSCHAR, RULES)
            self.assertEqual(generated, OVAL_XML)
            self.assertEqual(report["evaluation"], {"facts_sha256": sha256(SYSCHAR),
                                                     "definitions_sha256": sha256(RULES), "facts_at": ""})
            self.assertEqual(report["host"], "lab.example")
            self.assertEqual(report["counts"]["unknown"], 1)
            with self.assertRaises(CatalogError):
                oval_evaluator.evaluate(SYSCHAR, b'<!DOCTYPE oval_definitions SYSTEM "file:///private">' + RULES)
            with self.assertRaises(CatalogError):
                oval_evaluator.evaluate(SYSCHAR, RULES.replace(b'"/>',
                    b'"><xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="file:///private"/></oval_definitions>'))
            self.assertEqual(invoke.call_count, 1)
        with patch.object(oval_evaluator.shutil, "which", return_value=None):
            with self.assertRaises(node_sources.SourceError) as missing:
                oval_evaluator.evaluate(SYSCHAR, RULES)
            self.assertEqual(missing.exception.status, 503)


    def test_offline_evaluator_reports_unavailable_workspace(self):
        from errno import ENOSPC
        from auditledger import oval_evaluator

        with (
            patch.object(oval_evaluator.shutil, "which", return_value="/usr/bin/oscap"),
            patch.object(oval_evaluator.tempfile, "TemporaryDirectory", side_effect=OSError(ENOSPC, "disk full")),
            self.assertRaises(node_sources.SourceError) as unavailable,
        ):
            oval_evaluator.evaluate(SYSCHAR, RULES)
        self.assertEqual(unavailable.exception.status, 503)


class SignedOvalTests(unittest.TestCase):
    def test_catalogue_requires_pinned_key_and_unchanged_detached_signature(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from auditledger.model import sha256

        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key = private.public_key()
        pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        signature = private.sign(RULES, padding.PKCS1v15(), hashes.SHA512())
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            definitions, detached, public_key = (root / filename for filename in ("rules.xml", "rules.xml.sig", "key.pem"))
            definitions.write_bytes(RULES)
            detached.write_bytes(signature)
            public_key.write_bytes(pem)
            config = node_sources.SignedDefinitions(path=str(definitions), signature=str(detached),
                                                    public_key=str(public_key), spki_sha256=sha256(der).upper())
            data, evidence = node_sources.read_definitions(config, 1024)
            self.assertEqual(data, RULES)
            self.assertEqual(evidence["spki_sha256"], sha256(der))
            self.assertEqual(evidence["key_bits"], 2048)
            self.assertEqual(node_sources.read_definitions(str(definitions), 1024), (RULES, None))
            with self.assertRaisesRegex(CatalogError, "закреплённым отпечатком"):
                node_sources.read_definitions(config.model_copy(update={"spki_sha256": "0" * 64}), 1024)
            definitions.write_bytes(RULES + b"\n")
            with self.assertRaisesRegex(CatalogError, "Подпись файла"):
                node_sources.read_definitions(config, 1024)
            from auditledger import app

            facts = root / "facts.xml"
            facts.write_bytes(SYSCHAR)
            source = node_sources.Source(id="signed-test", project_id=uuid4(), name="Test source", asset="192.0.2.25",
                                         platform="linux", format="oval-syschar", path=str(facts), definitions=config)
            with patch.object(app.oval_evaluator, "evaluate") as engine:
                data, report, message, status, _ = app.fetch_node_report(source)
                self.assertEqual((data, report, status), (None, None, 422))
                self.assertIn("Подпись файла", message)
                engine.assert_not_called()
