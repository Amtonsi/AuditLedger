import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from xml.etree.ElementTree import tostring

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from auditledger import auth, catalog, maintenance, oval, oval_evaluator, oval_profiles, task_windows, update_mirror
from auditledger.app import app, application
from auditledger.db import ROOT
from auditledger.oval_altex import WIN_DEF, WIN_FACTS
from auditledger.sources import bdu
from auditledger.sources.base import CatalogError
from test_sources import BDU_SYNTHETIC
from test_oval_altex import fixture as altex_fixture


class MirrorTemporaryDirectory(tempfile.TemporaryDirectory):
    def cleanup(self):
        for attempt in range(5):
            try:
                super().cleanup()
            except OSError as error:
                # Windows может ненадолго сохранять запись удалённого каталога, пока читающий процесс закрывает её.
                if getattr(error, "winerror", None) != 145 or attempt == 4:
                    raise
                time.sleep(0.1 * 2**attempt)
            else:
                return


class ProfileAndMirrorTests(unittest.TestCase):
    def test_managed_mirror_preparation_and_signed_packages(self):
        with MirrorTemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "state"
            key = Ed25519PrivateKey.generate()
            secret = root / "signing.pem"
            secret.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
            settings = {"AUDIT_UPDATE_ROOT": str(state), "AUDIT_MIRROR_SIGNING_KEY": str(secret)}
            with patch.dict(os.environ, settings, clear=True):
                mirror = state / "mirror"
                self.assertEqual(update_mirror.status()["status"], "unavailable")
                update_mirror.prepare_folders()
                update_mirror.prepare_folders()
                self.assertEqual(update_mirror.status()["status"], "no_keys")

                trust = state / "mirror-trust"
                public = key.public_key()
                fingerprint = hashlib.sha256(public.public_bytes_raw()).hexdigest()
                (trust / f"{fingerprint}.pem").write_bytes(public.public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
                self.assertEqual(update_mirror.status()["status"], "empty")
                archive = root / "catalog.zip"
                archive.write_bytes(b"catalog fixture")
                update_mirror.publish(mirror, "bdu", archive)
                update_mirror.publish(mirror, "oval", archive, {"profile": "windows-smb"})
                packages = update_mirror.status()["packages"]
                self.assertEqual([(item["kind"], item["profile"], item["error"]) for item in packages],
                                 [("bdu", None, None), ("oval", "windows-smb", None)])
                with patch("auditledger.maintenance.catalog.update", return_value={"records": 1}) as update:
                    self.assertEqual(maintenance.apply_operation("bdu", {"mirror": True}), {"records": 1})
                    stored = update.call_args.args[1]
                    data = stored.read_bytes()
                    stored.write_bytes(b"0" + data[1:])
                    with self.assertRaisesRegex(CatalogError, "SHA-256"):
                        maintenance.apply_operation("bdu", {"mirror": True})
                    self.assertEqual(update.call_count, 1)
                    update_mirror.publish(mirror, "bdu", archive)
                    self.assertEqual(maintenance.apply_operation("bdu", {"mirror": True}), {"records": 1})
                    self.assertEqual(stored.read_bytes(), data)
                    self.assertEqual(update.call_count, 2)
                update_mirror.index(mirror, "bdu").write_text("{}", encoding="utf-8")
                self.assertIsNotNone(update_mirror.status()["packages"][0]["error"])

    def test_mirror_preparation_requires_admin_and_csrf(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / "state"
            csrf = "a" * 43
            user = {"server_admin": False, "csrf": csrf, "must_change_password": False, "username": "Admin"}
            db = MagicMock()
            db.__enter__.return_value.execute.return_value.fetchall.return_value = []
            with patch.dict(os.environ, {"AUDIT_UPDATE_ROOT": str(state)}, clear=True), \
                    patch.dict(app.dependency_overrides, {auth.current_user: lambda: user}), \
                    patch("auditledger.server_ui.connect", return_value=db), \
                    TestClient(application, base_url="http://127.0.0.1:8080", follow_redirects=False) as client:
                endpoint = "/settings/mirror/prepare"
                headers = {"Origin": "http://127.0.0.1:8080"}
                self.assertEqual(client.post(endpoint, headers=headers, data={"csrf": csrf}).status_code, 403)
                user["server_admin"] = True
                missing = client.get("/settings")
                self.assertEqual(missing.status_code, 200)
                self.assertIn("Подготовить папки", missing.text)
                self.assertIn("Проверить зеркало", missing.text)
                self.assertEqual(client.post(endpoint, headers=headers, data={"csrf": "wrong"}).status_code, 403)
                self.assertFalse(state.exists())
                response = client.post(endpoint, headers=headers, data={"csrf": csrf})
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.headers["location"], "/settings#mirror")
                self.assertEqual(update_mirror.status()["status"], "no_keys")
                self.assertIn("Нужны открытые ключи", client.get("/settings").text)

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
        with MirrorTemporaryDirectory() as temp:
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
