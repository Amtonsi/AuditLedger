"""Проверяет соответствие сохранённых наблюдений Zeek заявленной политике TCP."""

from ipaddress import ip_address, ip_network
from typing import Annotated, Literal

from pydantic import Field, IPvAnyNetwork, StrictInt, StringConstraints, field_validator, model_validator

from .model import StrictModel
from .sources.base import CatalogError, json_document


VERSION = 1
MAX_POLICY = 64 * 1024
MAX_SAMPLES = 8
Label = Annotated[str, StringConstraints(strip_whitespace=True, max_length=100,
                                         pattern=r"^[^\x00-\x1f\x7f]+$")]
EXAMPLE_LOG = b"""{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.80","id.resp_p":8443,"proto":"tcp","conn_state":"SF","history":"ShADadfF"}
{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.80","id.resp_p":443,"proto":"tcp","conn_state":"S1","history":"ShADad"}
{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.80","id.resp_p":8080,"proto":"tcp","conn_state":"S0","history":"S"}
"""


class Rule(StrictModel):
    name: Label
    src: IPvAnyNetwork
    dst: IPvAnyNetwork
    dst_port: Annotated[StrictInt, Field(ge=1, le=65535)] | None = None
    expected: Literal["allow", "deny"]

    @field_validator("src", "dst", mode="before")
    @classmethod
    def validate_network(cls, value):
        if not isinstance(value, str) or len(value) > 64 or "%" in value:
            raise ValueError("Укажите IPv4, IPv6 или подсеть в формате CIDR.")
        return ip_network(value, strict=True)

    @model_validator(mode="after")
    def validate_families(self):
        if self.src.version != self.dst.version:
            raise ValueError("Адреса источника и получателя должны быть из одного семейства.")
        return self


class Policy(StrictModel):
    schema_version: Annotated[StrictInt, Field(ge=1, le=1)]
    name: Label
    rules: list[Rule] = Field(min_length=1, max_length=48)

    @model_validator(mode="after")
    def validate_overlap(self):
        names = set()
        for index, rule in enumerate(self.rules):
            if rule.name in names:
                raise ValueError("Названия правил должны различаться.")
            names.add(rule.name)
            for previous in self.rules[:index]:
                if (previous.expected != rule.expected and previous.src.version == rule.src.version
                        and previous.src.overlaps(rule.src) and previous.dst.overlaps(rule.dst)
                        and (None in (previous.dst_port, rule.dst_port) or previous.dst_port == rule.dst_port)):
                    raise ValueError("Разрешение и запрет пересекаются. Уточните сети или порт.")
        return self


def parse(data):
    if not 0 < len(data) <= MAX_POLICY:
        raise CatalogError("Файл политики пуст или превышает 64 КиБ.")
    try:
        document = data.decode("utf-8-sig")
        json_document(document)
    except ValueError as exc:
        raise CatalogError("Не удалось прочитать JSON политики.") from exc
    return Policy.model_validate_json(document)


def evaluate(policy, evidence):
    established = evidence["established"] if evidence else []
    flows = [(ip_address(record["src"]), ip_address(record["dst"]), record) for record in established]
    outcomes = []
    for rule in policy.rules:
        matching = [record for src, dst, record in flows
                    if src in rule.src and dst in rule.dst
                    and (rule.dst_port is None or rule.dst_port == record["port"])]
        if matching:
            status, reason = ("violation", "established_under_deny") if rule.expected == "deny" else (
                "observed", "established_under_allow")
        else:
            status, reason = "unknown", "no_directional_evidence" if evidence is None else "no_match"
        outcomes.append({"status": status, "reason": reason, "count": len(matching), "samples": matching[:MAX_SAMPLES]})
    return {"log_rows": evidence["rows"] if evidence else None, "established_rows": len(established),
            "outcomes": outcomes}


def example_policy():
    return Policy.model_validate({
        "schema_version": 1,
        "name": "Граница рабочих станций и серверов",
        "rules": [
            {"name": "Изоляция серверного сервиса", "src": "192.0.2.0/26", "dst": "192.0.2.64/26",
             "dst_port": 8443, "expected": "deny"},
            {"name": "Разрешённое соединение с приложением", "src": "192.0.2.0/26", "dst": "192.0.2.64/26",
             "dst_port": 443, "expected": "allow"},
            {"name": "Изоляция служебного порта", "src": "192.0.2.0/26", "dst": "192.0.2.64/26",
             "dst_port": 8080, "expected": "deny"},
        ],
    })
