import gzip
import io
import lzma
import tarfile
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from auditledger import node_sources, oval, oval_evaluator, scanoval_archive
from auditledger.app import fetch_node_report
from auditledger.model import sha256
from auditledger.sources.base import CatalogError


RULES = b'''<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
    <definitions><definition id="oval:example:def:1" version="1" class="vulnerability">
        <metadata><title>Debian example</title><reference source="CVE" ref_id="CVE-2025-1234"/></metadata>
    </definition></definitions>
</oval_definitions>'''
RESULT = b'''<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5">
    <results><system><definitions>
        <definition definition_id="oval:example:def:1" version="1" result="true"/>
    </definitions></system></results>
</oval_results>'''


def make_tar(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, content in files:
            item = tarfile.TarInfo(name)
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))
    return data.getvalue()


def make_deb(files):
    content = lzma.compress(make_tar(files))
    header = f"{'data.tar.xz':16}{0:12}{0:6}{0:6}{'100644':8}{len(content):10}`\n".encode("ascii")
    return b"!<arch>\n" + header + content + b"\n" * (len(content) % 2)


class ScanovalArchiveTests(unittest.TestCase):
    def test_import_pins_signature_and_publishes_only_valid_rules(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        signature = key.sign(RULES, padding.PKCS1v15(), hashes.SHA512())
        pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        fingerprint = sha256(der)
        repo = scanoval_archive.REPO
        definitions_path = "var/lib/scanoval/data/" + scanoval_archive.RULES
        program = make_deb([("./etc/scanoval/pubkey.pem", pem)])

        def bundle(xml):
            data = make_deb([(definitions_path, xml), (definitions_path + ".sig", signature)])
            return gzip.compress(make_tar([
                (f"{repo}/pool/main/s/scanoval/scanoval_1.0_amd64.deb", program),
                (f"{repo}/pool/content/s/scanoval-content-astra1.8/scanoval-content-astra1.8_1.0_amd64.deb", data),
                ("../../pubkey.pem", b"must not extract"),
            ]))

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "rules.tar.gz"
            destination = root / "imported"
            source.write_bytes(bundle(RULES + b" "))
            with self.assertRaises(CatalogError):
                scanoval_archive.import_astra18(source, destination, fingerprint)
            self.assertFalse(destination.exists())
            source.write_bytes(bundle(RULES))
            with self.assertRaises(CatalogError):
                scanoval_archive.import_astra18(source, destination, "0" * 64)
            self.assertFalse(destination.exists())
            report = scanoval_archive.import_astra18(source, destination, fingerprint)
            self.assertEqual(report["definition_classes"], {"vulnerability": 1})
            config = node_sources.SignedDefinitions.model_validate(report["definitions"]["linux"])
            data, verification = node_sources.read_definitions(config, oval.MAX_DEFINITIONS_FILE)
            self.assertEqual((data, verification), (RULES, report["verification"]))
            self.assertFalse((root / "pubkey.pem").exists())
            self.assertTrue(Path(report["directives"]).is_file())
            with self.assertRaises(CatalogError):
                scanoval_archive.import_astra18(source, destination, fingerprint)
            report_file = root / "node.xml"
            report_file.write_bytes(RESULT)
            profile = node_sources.Source(id="astra", project_id=uuid4(), name="Astra SE 1.8", asset="192.0.2.18",
                                          path=str(report_file), platform="linux", format="oval-results",
                                          definitions=config)
            _, normalized, message, status, _ = fetch_node_report(profile)
            self.assertEqual((message, status), ("", 200))
            self.assertEqual(normalized["counts"], {"true": 1})
            self.assertEqual(normalized["results"][0]["references"], ["CVE-2025-1234"])
            self.assertEqual(normalized["evaluation"]["signature"], verification)
            self.assertNotIn("facts_sha256", normalized["evaluation"])

    def test_definitions_limit_is_separate_from_results(self):
        padded = RULES.ljust(oval.MAX_RESULTS_FILE + 1, b" ")
        self.assertEqual(len(oval_evaluator.definitions_document(padded)), 1)
        with self.assertRaises(CatalogError):
            oval.parse(padded)
