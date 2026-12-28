"""JSON v1 input uses unambiguous field names and an integer version."""

import json
import unittest
from typing import Annotated

from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError

from auditledger.model import RunInput, Snapshot


DOCUMENT = (
    '{"schema_version":1,"platform":"windows","collector":"synthetic-test/1",'
    '"captured_at":"2001-01-01T01:02:03Z","os_release":"Example",'
    '"architecture":"demo","facts":{}}'
)
RUN = '{"asset_id":"00000000-0000-0000-0000-000000000001","snapshot":' + DOCUMENT + '}'
DUPLICATE_RUNS = (
    RUN.replace('"snapshot":', '"snapshot":null,"snapshot":'),
    RUN.replace('"os_release":', r'"os_\u0072elease":"Old","os_release":'),
    RUN.replace('"schema_version":', '"schema_version":2,"schema_version":'),
    RUN.replace('"facts":', '"facts":{},"facts":'),
)


class SnapshotJsonTests(unittest.TestCase):
    def test_valid_document_round_trips_in_json_mode(self):
        for raw in (DOCUMENT, DOCUMENT.encode(), bytearray(DOCUMENT.encode())):
            with self.subTest(kind=type(raw).__name__):
                item = Snapshot.model_validate_json(raw, strict=True)
                self.assertEqual(Snapshot.model_validate_json(item.model_dump_json()), item)
                self.assertIs(type(item.schema_version), int)
                self.assertEqual(item.os_release, "Example")
                self.assertEqual(item.facts, {})
                run = RunInput(asset_id="00000000-0000-0000-0000-000000000001", snapshot=item)
                self.assertEqual(run.snapshot.model_dump(mode="json"), json.loads(DOCUMENT))

    def test_version_is_not_coerced_to_one(self):
        for value in ("true", "1.0", "1e0", '"1"', "null", "2"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                Snapshot.model_validate_json(DOCUMENT.replace('"schema_version":1', '"schema_version":' + value))

    def test_preparsed_version_is_also_strict(self):
        for value in (True, 1.0):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                Snapshot.model_validate({**json.loads(DOCUMENT), "schema_version": value})

    def test_raw_run_body_is_checked_before_using_the_preparsed_model(self):
        for raw in DUPLICATE_RUNS:
            # A normal JSON decode has already lost the original occurrence.
            self.assertEqual(RunInput.model_validate(json.loads(raw)).snapshot.os_release, "Example")
            for check in (RunInput.check_json_names, RunInput.model_validate_json):
                with self.subTest(raw=raw, check=check.__name__), self.assertRaises(ValidationError):
                    check(raw.encode())

    def test_run_input_preserves_optional_fields(self):
        item = RunInput.model_validate_json(RUN)
        self.assertEqual(item.disabled, [])
        self.assertNotIn("disabled", item.model_fields_set)
        with_list = RUN.replace('"snapshot":', '"disabled":["α","пример"],"snapshot":')
        RunInput.check_json_names(with_list.encode())
        self.assertEqual(RunInput.model_validate_json(with_list).disabled, ["α", "пример"])

    def test_duplicate_fields_do_not_replace_previous_values(self):
        for first in ('"schema_version":2', '"os_release":"First"', '"facts":{}', r'"os_\u0072elease":"First"'):
            with self.subTest(first=first), self.assertRaises(ValidationError):
                Snapshot.model_validate_json(("{" + first + "," + DOCUMENT[1:]).encode())

    def test_duplicate_names_inside_objects_and_arrays(self):
        # Ignored extensions isolate the syntax check from the snapshot field schema.
        for record in ('{"label":"one","label":"two"}', r'[{"имя":1,"\u0438мя":2}]'):
            with self.subTest(record=record), self.assertRaises(ValidationError):
                Snapshot.model_validate_json('{"extra":' + record + ',' + DOCUMENT[1:], extra="ignore")
        valid = '{"extra":[{"имя":1},{"имя":2}],' + DOCUMENT[1:]
        self.assertEqual(Snapshot.model_validate_json(valid, extra="ignore").os_release, "Example")

    def test_malformed_input_keeps_the_validation_error_contract(self):
        for raw in (b"", b"\xff", b"{", DOCUMENT + "{}", DOCUMENT.replace("Example", "")):
            with self.subTest(raw=raw), self.assertRaises(ValidationError):
                Snapshot.model_validate_json(raw)


class RunPayloadTests(unittest.IsolatedAsyncioTestCase):
    async def test_request_dependency_rejects_duplicate_names_after_fastapi_decoding(self):
        from auditledger.app import run_payload

        app = FastAPI()

        @app.post("/example", status_code=201)
        async def echo(payload: Annotated[RunInput, Depends(run_payload)]):
            return payload.model_dump(mode="json", exclude_unset=True)

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test", trust_env=False,
            headers={"Content-Type": "application/json"},
        ) as client:
            for raw in (RUN, RUN.replace('"snapshot":', '"disabled":["α","пример"],"snapshot":')):
                with self.subTest(raw=raw):
                    response = await client.post("/example", content=raw.encode())
                    self.assertEqual(response.status_code, 201)
                    self.assertEqual(response.json(), json.loads(raw))
            for raw in DUPLICATE_RUNS:
                with self.subTest(raw=raw):
                    response = await client.post("/example", content=raw.encode())
                    self.assertEqual(response.status_code, 422)
