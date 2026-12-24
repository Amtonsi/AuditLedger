import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from auditledger import consolidation


FIXTURES = Path(__file__).resolve().parents[1] / "server" / "tests" / "fixtures"


class RustConsolidationCompatibilityTests(unittest.TestCase):
    def test_rust_package_decodes_and_signature_verifies_in_python(self):
        envelope = consolidation.decode((FIXTURES / "rust-consolidation.json").read_bytes())
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(envelope.public_key)).verify(
            bytes.fromhex(envelope.signature), envelope.body()
        )
        self.assertEqual(envelope.report.title, "HTTP exchange")
        self.assertEqual(envelope.report.counts(), {"nodes": 1, "received": 1, "failed": 0, "findings": 2})

    def test_python_offset_fixture_keeps_the_signed_representation(self):
        data = (FIXTURES / "python-consolidation-offset.json").read_bytes()
        envelope = consolidation.decode(data)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(envelope.public_key)).verify(
            bytes.fromhex(envelope.signature), envelope.body()
        )
        self.assertEqual(envelope.report.started.isoformat(), "2026-01-01T08:00:00.123456+08:00")


if __name__ == "__main__":
    unittest.main()
