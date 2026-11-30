import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator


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


class Snapshot(StrictModel):
    schema_version: Literal[1]
    platform: Literal["windows", "linux"]
    collector: Literal["auditledger-local/1", "synthetic-test/1"]
    captured_at: datetime
    os_release: str = Field(pattern=r"^[a-zA-Z0-9._ +()-]{1,100}$")
    architecture: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,32}$")
    facts: dict[FactKey, Fact] = Field(max_length=5)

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


class RunInput(StrictModel):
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
