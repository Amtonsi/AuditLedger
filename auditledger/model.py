import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel, ConfigDict, Field, StrictBool, StrictInt, ValidationError, field_validator, model_validator,
)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


FactKey = Literal[
    "windows.firewall.domain", "windows.firewall.private", "windows.firewall.public",
    "linux.aslr", "linux.ipv4_forwarding",
]
ResultStatus = Literal["detected", "not_detected", "not_applicable", "unknown", "error", "skipped"]


class Fact(StrictModel):
    state: Literal["observed", "unavailable", "denied", "error"]
    value: StrictBool | StrictInt | None = None

    @model_validator(mode="after")
    def check_state(self):
        if (self.state == "observed") != (self.value is not None):
            raise ValueError("Only observed facts carry a value")
        return self


def _check_snapshot_names(pairs):
    """Check decoded names separately for every object, before any dict can overwrite them."""
    seen = set()
    for name, _ in pairs:
        if name in seen:
            raise ValueError("Duplicate snapshot field")
        seen.add(name)


class _SnapshotInput(StrictModel):
    @classmethod
    def check_json_names(cls, json_data):
        # Field validators see only the last occurrence of each key after JSON decoding.
        try:
            json.loads(json_data, object_pairs_hook=_check_snapshot_names)
        except (ValueError, RecursionError) as error:
            raise ValidationError.from_exception_data(
                cls.__name__,
                [{"type": "json_invalid", "loc": (), "input": None, "ctx": {"error": str(error)}}],
                input_type="json",
            ) from error

    @classmethod
    def model_validate_json(cls, json_data, **options):
        if isinstance(json_data, bytearray):
            json_data = bytes(json_data)
        if isinstance(json_data, (str, bytes)):
            cls.check_json_names(json_data)
        return super().model_validate_json(json_data, **options)


class Snapshot(_SnapshotInput):
    schema_version: Literal[1]
    platform: Literal["windows", "linux"]
    collector: Literal["auditledger-local/1", "synthetic-test/1"]
    captured_at: datetime
    os_release: str = Field(pattern=r"^[a-zA-Z0-9._ +()-]{1,100}$")
    architecture: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,32}$")
    facts: dict[FactKey, Fact] = Field(max_length=5)

    @field_validator("schema_version", mode="before")
    @classmethod
    def integer_version(cls, value):
        if type(value) is not int:
            raise ValueError("Snapshot version must be an integer")
        return value

    @model_validator(mode="after")
    def check_facts(self):
        if self.captured_at.tzinfo is None or self.captured_at > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError("Expected a zoned, non-future observation time")
        for key, fact in self.facts.items():
            if not key.startswith(self.platform + "."):
                raise ValueError("Fact does not belong to snapshot platform")
            if fact.state != "observed":
                continue
            if self.platform == "windows" and type(fact.value) is not bool:
                raise ValueError("Windows firewall state must be a boolean")
            if self.platform == "linux":
                allowed = (0, 1, 2) if key == "linux.aslr" else (0, 1)
                if type(fact.value) is not int or fact.value not in allowed:
                    raise ValueError("Unexpected Linux sysctl value")
        return self


class AssetInput(StrictModel):
    label: str = Field(min_length=1, max_length=120)


class RunInput(_SnapshotInput):
    asset_id: UUID
    snapshot: Snapshot
    disabled: list[str] = Field(default_factory=list, max_length=20)


class WorkerCall(StrictModel):
    protocol: Literal[1]
    engine_version: Literal["0.1.0"]
    worker: str = Field(pattern=r"^[A-Za-z0-9._-]{1,48}$")


class LeaseCall(WorkerCall):
    fencing_token: int = Field(gt=0)


class Evaluation(StrictModel):
    rule_id: str = Field(max_length=80)
    status: ResultStatus
    reason: Literal["condition_met", "condition_not_met", "platform_mismatch", "missing_fact",
                    "fact_unavailable", "fact_denied", "collection_error", "rule_disabled"]


class CompleteCall(LeaseCall):
    results: list[Evaluation] = Field(max_length=200)
