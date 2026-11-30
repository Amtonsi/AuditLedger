import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from pydantic import Field, StrictBool, StringConstraints, model_validator

from .model import StrictModel
from .sources.base import CatalogError, json_document


MAX_REPORT = 240 * 1024
RULESET = "1"
Text = Annotated[str, StringConstraints(strip_whitespace=True, max_length=160,
                                        pattern=r"^[^\x00-\x1f\x7f]+$")]
FactKey = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,159}$")]
Reference = Annotated[str, StringConstraints(pattern=r"^(CVE-[0-9]{4}-[0-9]{4,19}|BDU:[0-9]{4}-[0-9]{1,12}|BDA:(?:[A-Z]{1,10}[0-9]{3,12}|[0-9]{4}-[0-9]{1,12}))$")]
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.ASCII,
)
UNKNOWN_VALUES = {"n/a", "unknown", "unspecified", "not applicable", "*", "-", "?"}


def semver(value):
    match = SEMVER.fullmatch(value) if len(value) <= 160 else None
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    identifiers = []
    for part in pre.split(".") if pre else ():
        if part.isdigit() and len(part) > 1 and part.startswith("0"):
            return None
        identifiers.append((0, int(part)) if part.isdigit() else (1, part))
    return (int(major), int(minor), int(patch), pre is None, tuple(identifiers))


def same(a, b):
    return a is not None and b is not None and a.casefold() == b.casefold()


class Identity(StrictModel):
    vendor: Text
    product: Text
    platform: Text | None = None
    distribution: Text | None = None


class Product(Identity):
    version: Text | None = None
    origin: Literal["upstream", "distribution", "unknown"] = "unknown"
    package_name: Text | None = None
    package_collection: Text | None = None
    components: dict[FactKey, StrictBool] = Field(default_factory=dict, max_length=40)
    settings: dict[FactKey, StrictBool] = Field(default_factory=dict, max_length=40)
    patches: dict[FactKey, StrictBool] = Field(default_factory=dict, max_length=40)


class Condition(StrictModel):
    fact: Literal["components", "settings", "patches"]
    key: FactKey
    expected: StrictBool


class LocalRule(Identity):
    origin: Literal["upstream", "distribution"]
    advisory: Text
    version: Text
    version_type: Literal["exact", "semver"]
    less_than: Text | None = None
    less_than_or_equal: Text | None = None
    status: Literal["affected", "unaffected"]
    conditions: list[Condition] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def validate_comparison(self):
        bounds = [value for value in (self.less_than, self.less_than_or_equal) if value is not None]
        if self.origin == "distribution" and (
            self.version_type != "exact" or not self.distribution or not self.platform
        ):
            raise ValueError("У правила для дистрибутива должны быть точная сборка, дистрибутив и платформа.")
        if self.origin == "upstream" and self.distribution:
            raise ValueError("Для upstream значение distribution неприменимо.")
        if len(bounds) > 1 or (bounds and self.version_type != "semver"):
            raise ValueError("Для диапазона SemVer разрешена одна верхняя граница.")
        if self.version_type == "semver":
            values = [semver(value) for value in [self.version, *bounds]]
            if None in values or (bounds and (
                values[0] > values[1] or self.less_than is not None and values[0] == values[1]
            )):
                raise ValueError("Некорректная граница SemVer.")
        keys = {(condition.fact, condition.key) for condition in self.conditions}
        if len(keys) != len(self.conditions):
            raise ValueError("Условие по одному факту должно встречаться один раз.")
        return self


class Check(StrictModel):
    reference: Reference
    product: Product
    rule: LocalRule | None = None


def normalize_asset(value):
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return value


class Inventory(StrictModel):
    schema_version: Literal[1]
    asset: Text
    captured_at: datetime
    method: Literal["local_snapshot", "authenticated_export", "manual_inventory", "synthetic"]
    completeness: Literal["complete", "partial", "failed"]
    collection_detail: Text | None = None
    checks: list[Check] = Field(min_length=1, max_length=48)

    @model_validator(mode="after")
    def validate_collection(self):
        if self.captured_at.tzinfo is None or self.captured_at > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError("У времени сбора должен быть часовой пояс. Укажите дату сбора.")
        if self.completeness != "complete" and not self.collection_detail:
            raise ValueError("Для неполного сбора укажите причину в collection_detail.")
        self.asset = normalize_asset(self.asset)
        return self


def parse(data):
    try:
        document = data.decode("utf-8-sig")
        json_document(document)
    except ValueError as exc:
        raise CatalogError("Некорректный JSON") from exc
    return Inventory.model_validate_json(document)


def source_for(reference):
    return "cve" if reference.startswith("CVE-") else reference[:3].lower()


def match_semver(version, start, upper, inclusive):
    actual, minimum = semver(version), semver(start)
    maximum = semver(upper) if upper and upper != "*" else None
    if actual is None or minimum is None or (upper not in (None, "*") and maximum is None):
        return None
    if upper is None:
        return actual == minimum
    return actual >= minimum and (maximum is None or actual < maximum or inclusive and actual == maximum)


def local_result(product, rule):
    evidence = {"advisory": rule.advisory, "comparison": rule.model_dump(mode="json", exclude={"conditions"}),
                "conditions": []}
    if not (same(product.vendor, rule.vendor) and same(product.product, rule.product)
            and product.origin == rule.origin
            and (not rule.platform or same(product.platform, rule.platform))
            and (not rule.distribution or same(product.distribution, rule.distribution))):
        return "unknown", "rule_identity", evidence
    if not product.version or product.version.casefold() in UNKNOWN_VALUES:
        return "unknown", "missing_version", evidence
    if rule.version_type == "exact":
        matched = product.version == rule.version
    else:
        matched = match_semver(product.version, rule.version, rule.less_than or rule.less_than_or_equal,
                               rule.less_than_or_equal is not None)
    if matched is not True:
        return "unknown", "version_outside_rule" if matched is False else "unsupported_version", evidence
    for condition in rule.conditions:
        actual = getattr(product, condition.fact).get(condition.key)
        evidence["conditions"].append({**condition.model_dump(), "actual": actual})
    conditions = evidence["conditions"]
    if rule.status == "affected" and any(row["actual"] is not None and row["actual"] != row["expected"]
                                         for row in conditions):
        return "unaffected", "condition_false", evidence
    if any(row["actual"] is None for row in conditions):
        return "unknown", "condition_missing", evidence
    if any(row["actual"] != row["expected"] for row in conditions):
        return "unknown", "condition_false", evidence
    return rule.status, "local_match", evidence


def version_status(actual, row):
    start = row["version"]
    upper = row.get("lessThan") or row.get("lessThanOrEqual")
    if upper is None:
        return row["status"] if actual == start else False
    if row.get("versionType") != "semver":
        return None
    matched = match_semver(actual, start, upper, "lessThanOrEqual" in row)
    if not matched:
        return matched
    changes = []
    for change in row.get("changes", []):
        change_at = semver(change["at"])
        if change_at is None or not match_semver(change["at"], start, upper, "lessThanOrEqual" in row):
            return None
        changes.append((change_at, change["status"]))
    if len({at for at, _ in changes}) != len(changes):
        return None
    actual_key = semver(actual)
    return max(((at, status) for at, status in changes if at <= actual_key),
               default=(None, row["status"]))[1]


def product_status(product, affected):
    platforms = affected.get("platforms", [])
    if platforms and not any(same(product.platform, name) for name in platforms):
        return "unknown", "platform_unspecified" if product.platform is None else "platform_outside_rule", {}
    for field, fact in (("packageName", product.package_name), ("collectionURL", product.package_collection)):
        if affected.get(field) and affected[field] != fact:
            return "unknown", "package_identity", {}
    if any(affected.get(field) for field in ("modules", "programFiles", "programRoutines")):
        return "unknown", "catalog_conditions", {}
    rows = affected.get("versions", [])
    matches = [(version_status(product.version, row), row) for row in rows]
    states = {status for status, _ in matches if isinstance(status, str)}
    if any(status is None for status, _ in matches) or len(states) > 1:
        return "unknown", "unsupported_version", {}
    if states:
        return states.pop(), "catalog_match", {"versions": [row for status, row in matches if status is not False]}
    default = affected.get("defaultStatus", "unknown")
    return default, "catalog_default", {"default_status": default, "version_entries_checked": len(rows)}


def catalog_result(product, record):
    if product.origin != "upstream":
        return "unknown", "package_advisory", {}
    if not product.version or product.version.casefold() in UNKNOWN_VALUES:
        return "unknown", "missing_version", {}
    if record["state"] != "PUBLISHED":
        return "unknown", "record_unavailable", {}
    candidates = [
        item for container in record["containers"] if container["origin"] == "cna"
        for item in container["data"].get("affected", [])
        if product.vendor.casefold() not in UNKNOWN_VALUES
        and product.product.casefold() not in UNKNOWN_VALUES
        and same(product.vendor, item.get("vendor")) and same(product.product, item.get("product"))
    ]
    if not candidates:
        return "unknown", "product_identity", {}
    evaluated = [product_status(product, item) for item in candidates]
    for status, reason, evidence in evaluated:
        if status == "affected" and all(other == "affected" or other_reason == "platform_outside_rule"
                                       for other, other_reason, _ in evaluated):
            return status, reason, evidence
    if len(evaluated) == 1:
        return evaluated[0]
    if all(status == "unaffected" for status, _, _ in evaluated):
        return "unaffected", "catalog_match", {"alternatives": [evidence for _, _, evidence in evaluated]}
    return "unknown", "catalog_ambiguous", {}


def evaluate(inventory, records):
    results = []
    for check in inventory.checks:
        record = records.get(check.reference)
        if inventory.completeness == "failed":
            status, reason, evidence = "unknown", "collection_failed", {}
        elif check.rule is not None:
            status, reason, evidence = local_result(check.product, check.rule)
        elif record is None:
            status, reason, evidence = "unknown", "record_missing", {}
        elif source_for(check.reference) != "cve":
            status, reason, evidence = "unknown", "local_rule_required", {}
        else:
            status, reason, evidence = catalog_result(check.product, record["normalized"])
        provenance = {key: record[key] for key in ("revision", "revision_label", "coverage", "sha256")} if record else None
        results.append({"reference": check.reference, "engine": "local" if check.rule else "catalog",
                        "catalog": provenance, "status": status, "reason": reason, "evidence": evidence})
    return results
