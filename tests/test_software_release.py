import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from auditledger import software_release
from auditledger.sources.base import CatalogError


class SoftwareReleaseTests(unittest.TestCase):
    def test_signed_release_lifecycle_and_content_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            trust = directory / "trust"
            trust.mkdir()
            private = Ed25519PrivateKey.generate()
            key = directory / "private.pem"
            key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
            public = private.public_key()
            fingerprint = hashlib.sha256(public.public_bytes_raw()).hexdigest()
            (trust / (fingerprint + ".pem")).write_bytes(
                public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            )
            root = directory / "build"
            package = root / "auditledger"
            package.mkdir(parents=True)
            (root / "pyproject.toml").write_text('[project]\nversion = "1.2.3"\n', encoding="utf-8")
            (package / "__main__.py").write_text('print("release fixture")\n', encoding="utf-8")
            (package / "app.py").write_text("# fixture\n", encoding="utf-8")
            archive = directory / "release.zip"
            store = directory / "store"
            with patch.dict(os.environ, {"AUDIT_SOFTWARE_SIGNING_KEY": str(key),
                                         "AUDIT_SOFTWARE_TRUST_DIR": str(trust)}):
                self.assertEqual(software_release.build(archive, root=root), "1.2.3")
                self.assertEqual(software_release.prepare(archive, store)["signer"], fingerprint)
                self.assertIsNone(software_release.selected(store))
                self.assertEqual(software_release.activate(store, "1.2.3")["version"], "1.2.3")
                self.assertEqual(software_release.selected(store), "1.2.3")
                self.assertEqual(software_release.run(store, "migrate"), 0)
                (package / "app.py").write_text("# different same version\n", encoding="utf-8")
                other = directory / "different.zip"
                software_release.build(other, root=root)
                with self.assertRaisesRegex(CatalogError, "другим содержимым"):
                    software_release.prepare(other, store)
                modified = directory / "modified.zip"
                with ZipFile(archive) as signed, ZipFile(modified, "w") as target:
                    for name in signed.namelist():
                        target.writestr(name, b"# tampered" if name == "auditledger/app.py" else signed.read(name))
                with self.assertRaisesRegex(CatalogError, "Хеш"):
                    software_release.prepare(modified, store)
                (store / "archives/1.2.3.zip").write_bytes(modified.read_bytes())
                with self.assertRaisesRegex(CatalogError, "Хеш"):
                    software_release.run(store, "migrate")
                self.assertEqual(software_release.selected(store), "1.2.3")
