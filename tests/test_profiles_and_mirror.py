import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree.ElementTree import tostring

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from auditledger import catalog, oval, oval_evaluator, oval_profiles, task_windows, update_mirror
from auditledger.db import ROOT
from auditledger.oval_altex import WIN_DEF, WIN_FACTS
from auditledger.sources import bdu
from auditledger.sources.base import CatalogError
from test_sources import BDU_SYNTHETIC
from test_oval_altex import fixture as altex_fixture


class ProfileAndMirrorTests(unittest.TestCase):
    def test_weekly_window_wraps_sunday_and_validates_clock(self):
        self.assertEqual(task_windows.intervals("7 22:20-01:30"), [(0, 90), (9980, 10080)])
        self.assertEqual(task_windows.intervals("1 00:00-24:00"), [(0, 1440)])
        for invalid in ("5-1 00:00-24:00", "1 24:00-01:00", "1 00:00-24:20", "8 01:00-03:00"):
            with self.assertRaises(CatalogError):
                task_windows.intervals(invalid)

    def test_windows_policy_uses_captured_registry_evidence(self):
        facts, _ = altex_fixture("registry", "value", "1", "1", datatype="int",
                                 definitions_namespace=WIN_DEF, facts_namespace=WIN_FACTS)
        raw = tostring(facts).replace(b"oval:fixture:obj:1", b"oval:org.auditledger.windows:obj:1")
        rules = (ROOT / "checks/windows-smb-signing.oval.xml").read_bytes()
        data, report = oval_evaluator.evaluate(raw, rules, platform="windows")
        self.assertEqual(report["evaluation"]["mode"], "windows-recorded")
        self.assertIn(b'definition_id="oval:org.auditledger.windows:def:1" version="1" result="true"', data)
        self.assertIn(b'definition_id="oval:org.auditledger.windows:def:2" version="1" result="unknown"', data)
        self.assertEqual([(row["class"], row["result"]) for row in report["policy_results"]],
                         [("compliance", "true"), ("compliance", "unknown")])

    def test_signed_oval_profile_is_pinned_and_mirror_detects_tampering(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            trust = root / "trust"
            trust.mkdir()
            signing_key = Ed25519PrivateKey.generate()
            secret = root / "private.pem"
            secret.write_bytes(signing_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
            public = signing_key.public_key()
            fingerprint = hashlib.sha256(public.public_bytes_raw()).hexdigest()
            (trust / f"{fingerprint}.pem").write_bytes(public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            settings = {f"AUDIT_{prefix}_{field}": str(value) for prefix in ("OVAL", "MIRROR")
                        for field, value in (("SIGNING_KEY", secret), ("TRUST_DIR", trust))}
            with patch.dict(os.environ, settings):
                xml = (ROOT / "checks/windows-smb-signing.oval.xml").read_bytes()
                bundle = root / "oval.zip"
                info = oval_profiles.pack("windows-smb", "windows", xml, bundle)
                self.assertEqual(info["records"], 2)
                self.assertEqual(oval_profiles.install(bundle, root)["sha256"], info["sha256"])
                data, evidence = oval_profiles.resolve(root, "windows-smb", info["sha256"], "windows")
                self.assertEqual(data, xml)
                self.assertEqual(evidence["sha256"], fingerprint)
                with self.assertRaisesRegex(CatalogError, "платформа"):
                    oval_profiles.resolve(root, "windows-smb", info["sha256"], "linux")
                package = root / "bdu.zip"
                catalog.write_package(package, "bdu", "selection", [("sample.xml", bdu.URL, BDU_SYNTHETIC)])
                mirror = root / "mirror"
                expected = update_mirror.publish(mirror, "bdu", package)
                exposed, verified = update_mirror.consume(mirror, "bdu")
                self.assertEqual(verified, expected)
                contents = exposed.read_bytes()
                exposed.write_bytes(b"\0" + contents[1:])
                with self.assertRaisesRegex(CatalogError, "SHA-256"):
                    update_mirror.consume(mirror, "bdu")
