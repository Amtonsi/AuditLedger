"""Signed, portable summaries of completed project assessments."""

from typing import Annotated, Literal
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException
from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, Field, StringConstraints, ValidationError, model_validator

from . import export_signature, oval
from .model import StrictModel, canonical, sha256
from .oval_export import INVALID_XML
from .sources.base import CatalogError, json_document


MAX_PACKAGE = 8 * 1024**2
MAX_FINDINGS = 24_000
SHORT = Annotated[str, StringConstraints(max_length=160, pattern=r"^[^\x00-\x1f\x7f\uFFFE\uFFFF]*$")]
DETAIL = Annotated[str, StringConstraints(max_length=640, pattern=r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\uFFFE\uFFFF]*$")]
Kind = Literal["inventory", "oval-results", "oval-syschar"]
Status = Literal["affected", "unaffected", "true", "false", "unknown", "error", "not evaluated", "not applicable"]


class Finding(StrictModel):
    identifier: SHORT
    status: Status
    kind: Literal["vulnerability", "applicability", "patch", "compliance"]
    title: DETAIL = ""
    references: list[SHORT] = Field(default_factory=list, max_length=16)
    detail: DETAIL = ""
    version: SHORT = ""
    instance: SHORT = ""


class Node(StrictModel):
    asset: SHORT
    source: SHORT
    source_key: SHORT
    kind: Kind
    platform: Literal["windows", "linux"] | None
    status: int = Field(ge=100, le=599, strict=True)
    imported: bool
    evaluated: bool
    report_id: UUID | None
    input_sha256: export_signature.HexDigest | None
    message: DETAIL = ""
    findings: list[Finding] = Field(default_factory=list, max_length=MAX_FINDINGS)

    @model_validator(mode="after")
    def evidence(self):
        if (bool(self.report_id) != bool(self.input_sha256)
                or self.report_id and (not self.imported or self.status != 200)
                or not self.report_id and (self.findings or self.evaluated)):
            raise ValueError("Inconsistent node report evidence")
        return self


class Report(StrictModel):
    origin_project: UUID
    run: UUID
    title: SHORT
    scope: SHORT
    started: AwareDatetime
    finished: AwareDatetime
    catalogs: dict[Literal["bdu", "bda", "cve"], UUID]
    nodes: list[Node] = Field(max_length=128)

    @model_validator(mode="after")
    def bounds(self):
        if self.started > self.finished or sum(len(node.findings) for node in self.nodes) > MAX_FINDINGS:
            raise ValueError("Invalid run time or finding limit")
        return self

    def counts(self):
        return {
            "nodes": len(self.nodes),
            "received": sum(bool(node.report_id) for node in self.nodes),
            "failed": sum(not node.report_id for node in self.nodes),
            "findings": sum(len(node.findings) for node in self.nodes),
        }


class Envelope(StrictModel):
    version: Literal["auditledger-consolidation-v1"]
    report: Report
    public_key: export_signature.HexDigest
    signature: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{128}$")]

    def body(self):
        return canonical({"version": self.version, "report": self.report.model_dump(mode="json")})


def clean(text, single_line=False):
    text = INVALID_XML.sub("\ufffd", text or "")
    return " ".join(text.split())[:160] if single_line else text[:640]


def finding_rows(row, kind):
    if kind == "inventory":
        return [Finding(identifier=result["reference"], status=result["status"], kind="applicability",
                        references=[result["reference"]], detail=clean(result["reason"]))
                for result in row["results"]]
    report = row["report"]
    return [Finding(identifier=entry["id"], status=entry["result"], kind=entry.get("class", "vulnerability"),
                    title=clean(entry["title"]), references=entry["references"],
                    version=str(entry["version"]), instance=str(entry["instance"]))
            for entry in (*report["results"], *report.get("policy_results", ()))]


def local_report(db, project_id, run_id):
    saved = db.execute("""
        SELECT id, payload, result, started_at, finished_at FROM server_operations
        WHERE project_id = %s AND id = %s AND status = 'completed' AND result ? 'stages'
    """, (project_id, run_id)).fetchone()
    if saved is None:
        raise HTTPException(404, "Сводный отчёт запуска не найден.")
    outcomes = saved["result"]["outcomes"]
    ids = {"inventory": [], "oval": []}
    for entry in outcomes:
        if entry["link"]:
            ids["inventory" if entry["origin"] == "inventory" else "oval"].append(
                UUID(entry["link"].rsplit("report_id=", 1)[1]))
    inventories = db.execute("""
        SELECT id, asset, input_sha256, results, inventory #>> '{import_source,platform}' AS platform
        FROM applicability_reports
        WHERE project_id = %s AND id = ANY(%s)
    """, (project_id, ids["inventory"])).fetchall()
    ovals = db.execute("""
        SELECT id, asset, input_sha256, report, platform FROM oval_reports
        WHERE project_id = %s AND id = ANY(%s)
    """, (project_id, ids["oval"])).fetchall()
    reports = {row["id"]: row for row in (*inventories, *ovals)}
    nodes = []
    count = 0
    for entry in outcomes:
        report_id = UUID(entry["link"].rsplit("report_id=", 1)[1]) if entry["link"] else None
        row = reports.get(report_id)
        if report_id and (row is None or row["asset"] != entry["asset"]):
            raise CatalogError("Сохранённая оценка узла недоступна для экспорта.")
        if row:
            if entry["origin"] == "inventory":
                count += len(row["results"])
            else:
                count += len(row["report"]["results"]) + len(row["report"].get("policy_results", ()))
        if count > MAX_FINDINGS:
            raise CatalogError("Отчёт превышает лимит результатов. Сузьте область задания.")
        nodes.append(Node(asset=clean(entry["asset"], True), source=clean(entry["source"], True),
                          source_key=clean(entry["source_key"], True), platform=row["platform"] if row else None,
                          kind=entry["origin"], status=entry["status"], imported=entry["imported"],
                          evaluated=entry["evaluated"], report_id=report_id,
                          input_sha256=row["input_sha256"] if row else None, message=clean(entry["message"]),
                          findings=finding_rows(row, entry["origin"]) if row else []))
    return Report(origin_project=project_id, run=run_id, title=clean(saved["payload"]["name"], True),
                  scope=clean(saved["payload"].get("scope", ""), True), started=saved["started_at"],
                  finished=saved["finished_at"], catalogs=saved["result"].get("catalogs", {}), nodes=nodes)


def encode(report, key):
    public = key.public_key().public_bytes_raw().hex()
    envelope = Envelope(version="auditledger-consolidation-v1", report=report, public_key=public, signature="0" * 128)
    envelope.signature = key.sign(envelope.body()).hex()
    data = envelope.model_dump_json().encode("utf-8")
    if len(data) > MAX_PACKAGE:
        raise CatalogError("Размер пакета превышает 8 МиБ. Сузьте область задания.")
    return data


def decode(data):
    if not data or len(data) > MAX_PACKAGE:
        raise CatalogError("Выберите файл пакета размером до 8 МиБ.")
    try:
        json_document(data)
        return Envelope.model_validate_json(data)
    except (CatalogError, ValidationError) as exc:
        raise CatalogError("Файл не соответствует формату пакета AuditLedger.") from exc


def accept(db, project, actor, envelope, size):
    report = envelope.report
    origin = db.execute("""
        SELECT public_key, enabled FROM project_exchange_origins
        WHERE project_id = %s AND origin_project = %s FOR SHARE
    """, (project, report.origin_project)).fetchone()
    if not origin or not origin["enabled"] or origin["public_key"] != envelope.public_key:
        raise CatalogError("Для проекта-источника требуется действующий доверенный ключ.")
    public = bytes.fromhex(origin["public_key"])
    body = envelope.body()
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(envelope.signature), body)
    except InvalidSignature as exc:
        raise CatalogError("Подпись пакета не прошла проверку.") from exc
    digest = sha256(body)
    counts = report.counts()
    new = db.execute("""
        INSERT INTO project_exchange_reports(project_id, origin_project, origin_run, digest, signer, title, finished_at,
            nodes, received, findings, payload_size, payload, imported_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (project_id, origin_project, origin_run) DO NOTHING RETURNING id
    """, (project, report.origin_project, report.run, digest, sha256(public),
          report.title, report.finished, counts["nodes"], counts["received"], counts["findings"], size,
          Jsonb(report.model_dump(mode="json")), actor)).fetchone()
    if new:
        db.execute("""
            INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES (%s, %s, 'consolidation_imported', %s)
        """, (project, actor, new["id"]))
        return new["id"], False
    prior = db.execute("""
        SELECT id, digest FROM project_exchange_reports WHERE project_id = %s AND origin_project = %s AND origin_run = %s
    """, (project, report.origin_project, report.run)).fetchone()
    if prior["digest"] != digest:
        raise HTTPException(409, "Этот запуск уже импортирован с другим содержимым.")
    return prior["id"], True
