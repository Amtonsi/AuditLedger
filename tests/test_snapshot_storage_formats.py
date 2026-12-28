"""Read existing synthetic storage formats in memory. No database or installed keys are used."""
import base64
import json
import os
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import zlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from auditledger import snapshot_storage as storage
from auditledger.model import canonical, sha256
from auditledger.sources.base import CatalogError


REPORT = {"label": "Пример 📦", "items": [False, 0, None, "", {"_at_rest": "nested"}]}
ROW = {"project_id": "example", "operation_id": "job", "asset": "sample",
       "sha256": sha256(canonical(REPORT))}


def as_text(data):
    return base64.b64encode(data).decode("ascii")


class SnapshotFormatTests(TestCase):
    def setUp(self):
        self.key = AESGCM.generate_key(bit_length=256)

    def open_saved(self, envelope, *, example_key=None):
        row = {**ROW, "report": envelope}
        with patch.object(storage, "load_key", return_value=example_key or self.key):
            return storage.open_snapshot(row)["report"]

    def package(self, body, width):
        nonce = os.urandom(12)
        data = AESGCM(self.key).encrypt(nonce, body, storage.associated_data(ROW))
        return {storage.MARKER: storage.SCHEME, "nonce": as_text(nonce), "encoding": "zlib-v1",
                "data": [as_text(data[n:n + width]) for n in range(0, len(data), width)]}

    def test_native_storage_example_keeps_nested_fields(self):
        # Written by the native compact_storage_example_for_both_readers test.
        data = json.loads((Path(__file__).parent / "fixtures" / "stored_compact_example.json").read_bytes())
        self.assertGreater(len(data["data"]), 1)
        self.assertEqual(self.open_saved(data, example_key=bytes([21]) * 32), REPORT)

    def test_compact_native_numbers_have_an_exact_round_trip(self):
        path = Path(__file__).parent / "fixtures" / "stored_compact_numbers.json"
        example = json.loads(path.read_bytes())
        original = example["canonical"].encode("ascii")
        expected = json.loads(original)
        self.assertNotEqual(canonical(expected), original)
        row = {**ROW, "sha256": sha256(original), "report": example["stored"]}
        with patch.object(storage, "load_key", return_value=bytes([53]) * 32):
            result = storage.open_snapshot(row)
        self.assertEqual(result["sha256"], row["sha256"])
        self.assertEqual(result["report"], expected)
        self.assertEqual(canonical(result["report"]), canonical(expected))
        self.assertIs(type(result["report"]["numbers"][-1]), int)
        self.assertEqual(result["report"]["numbers"][-1], 2**64 - 1)

    def test_compact_content_refuses_ambiguous_or_rounded_documents(self):
        for original in (
            b'{"n":1,"n":2}', b'{"n":1.00000000000000001}', b'{"n":1e-400}',
            b'{"n":1e400}', b'{"n":NaN}', b'[]', b'null',
        ):
            row = {**ROW, "sha256": sha256(original)}
            with self.subTest(original=original), self.assertRaises(CatalogError):
                storage._compact_content(row, original)

    def test_compact_content_verifies_the_exact_source_bytes(self):
        data = canonical(REPORT)
        self.assertEqual(storage._compact_content(ROW, data)["report"], REPORT)
        with self.assertRaisesRegex(CatalogError, "Контрольная сумма"):
            storage._compact_content(ROW, data + b" ")

    def test_compressed_chunks_are_decoded_independently(self):
        body = zlib.compress(canonical(REPORT))
        for width in (1, 2, 3, 12, 101, 4096):
            with self.subTest(width=width):
                self.assertEqual(self.open_saved(self.package(body, width)), REPORT)

    def test_original_single_string_format_is_still_readable(self):
        original = storage.seal({**ROW, "report": REPORT}, self.key)
        self.assertIsInstance(original["data"], str)
        self.assertNotIn("encoding", original)
        self.assertEqual(self.open_saved(original), REPORT)

    def test_invalid_shapes_are_not_treated_as_legacy(self):
        envelope = self.package(zlib.compress(canonical(REPORT)), 21)
        legacy = storage.seal({**ROW, "report": REPORT}, self.key)
        for replacement in (None, "", 0, False, [], {}, "unsupported"):
            with self.subTest(encoding=replacement), self.assertRaises(CatalogError):
                self.open_saved({**legacy, "encoding": replacement})
        for replacement in (None, "", {}, [], [False], ["***"], ["", *envelope["data"]], legacy["data"]):
            with self.subTest(data=type(replacement)), self.assertRaises(CatalogError):
                self.open_saved({**envelope, "data": replacement})

    def test_invalid_compressed_content_is_declined_without_returning_a_partial_document(self):
        body = zlib.compress(canonical(REPORT))
        for value in (b"", b"not a stream", body[:-1], body + b"extra", body + body,
                      zlib.compress(b"["), zlib.compress(b"null"), zlib.compress(b"{}")):
            with self.subTest(size=len(value)), self.assertRaises(CatalogError):
                self.open_saved(self.package(value, 19))
