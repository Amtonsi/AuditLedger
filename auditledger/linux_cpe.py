"""Conservative fallback for a literal Linux OS CPE reported by the node."""

import re
from uuid import UUID

from psycopg import Error
from psycopg.types.json import Jsonb

from .sources.bdu import CVE_ID


IDENTITY = r"[a-z0-9][a-z0-9._+~-]{0,63}"
OS_FIELDS = f"{IDENTITY}:{IDENTITY}:{IDENTITY}"
VERSION_CONSTRAINTS = {"versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"}


def normalize(value):
    if not isinstance(value, str):
        return None
    value = value.strip().strip("\"'").lower()
    if re.fullmatch(rf"cpe:/o:{OS_FIELDS}", value):
        return "cpe:2.3:o:" + value.removeprefix("cpe:/o:") + ":*" * 7
    if re.fullmatch(rf"cpe:2\.3:o:{OS_FIELDS}(?::\*){{7}}", value):
        return value
    return None


def objects(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def matches(record, cpe, mapped=None):
    if not isinstance(record, dict):
        return False
    if record.get("vulnStatus") in ("Rejected", "Deferred", "Awaiting Analysis"):
        return False
    for configuration in objects(record.get("configurations")):
        nodes = configuration.get("nodes")
        if (not isinstance(nodes, list) or len(nodes) != 1 or not isinstance(nodes[0], dict)
                or configuration.get("negate") or configuration.get("operator", "OR") not in ("AND", "OR")):
            continue
        node = nodes[0]
        if node.get("negate") or node.get("children") or node.get("operator") != "OR":
            continue
        for entry in objects(node.get("cpeMatch")):
            if entry.get("vulnerable") is not True:
                continue
            if entry.get("criteria") == cpe and not VERSION_CONSTRAINTS.intersection(entry):
                return True
            criterion = (mapped or {}).get(str(entry.get("matchCriteriaId")).lower())
            if criterion and entry.get("criteria") == criterion.get("criteria") and all(
                    entry.get(key) == criterion.get(key) for key in VERSION_CONSTRAINTS):
                return True
    return False


def dictionary_matches(db, cpe):
    products = db.execute("""
        SELECT r.external_id FROM catalog_sources s JOIN catalog_records r ON r.revision_id = s.active_revision
        WHERE s.name = 'nvd-cpe' AND r.kind = 'cpe' AND r.normalized @> %s
    """, (Jsonb({"cpeName": cpe, "deprecated": False}),)).fetchall()
    if not products:
        return {}
    names = {row["external_id"].lower() for row in products}
    rows = db.execute("""
        SELECT r.external_id, r.normalized FROM catalog_sources s JOIN catalog_records r ON r.revision_id = s.active_revision
        WHERE s.name = 'nvd-match' AND r.kind = 'cpe_match' AND r.normalized @> %s
        ORDER BY r.external_id LIMIT 257
    """, (Jsonb({"status": "Active", "matches": [{"cpeName": cpe}]}),)).fetchall()
    if len(rows) > 256:
        return {}
    mapped = {}
    for row in rows:
        criterion = row["normalized"]
        if isinstance(criterion.get("criteria"), str) and any(
                name.get("cpeName") == cpe and str(name.get("cpeNameId")).lower() in names
                for name in objects(criterion.get("matches"))):
            try:
                mapped[str(UUID(row["external_id"]))] = criterion
            except ValueError:
                continue
    return mapped


def evaluate(db, cpe):
    result = {"source": "nvd-cve", "cpe": cpe, "status": "unavailable", "findings": []}
    try:
        with db.transaction():
            revision = db.execute("""
                SELECT r.id, r.revision_label, r.coverage FROM catalog_sources s JOIN catalog_revisions r ON r.id = s.active_revision
                WHERE s.name = 'nvd-cve'
            """).fetchone()
            if revision is None:
                return result
            old_timeout = db.execute("SELECT current_setting('statement_timeout') AS value").fetchone()["value"]
            db.execute("SELECT set_config('statement_timeout', '5s', true)")
            mapped = dictionary_matches(db, cpe)
            criteria = [{"criteria": cpe, "vulnerable": True}]
            criteria.extend({"matchCriteriaId": key, "vulnerable": True}
                            for identifier in mapped for key in (identifier, identifier.upper()))
            configurations = [Jsonb({"configurations": [{"nodes": [{"cpeMatch": [item]}]}]})
                              for item in criteria]
            documents = db.execute("""
                SELECT external_id, normalized FROM catalog_records WHERE revision_id = %s AND kind = 'vulnerability'
                AND normalized @> ANY(%s::jsonb[]) ORDER BY external_id
            """, (revision["id"], configurations)).fetchall()
            db.execute("SELECT set_config('statement_timeout', %s, true)", (old_timeout,))
    except Error:
        return result
    findings = []
    for row in documents:
        if not CVE_ID.fullmatch(row["external_id"]) or not matches(row["normalized"], cpe, mapped):
            continue
        direct = matches(row["normalized"], cpe)
        findings.append({"id": row["external_id"], "status": "probable", "source": "nvd-cve",
                         "reason": "Точный CPE выпуска Linux совпадает с записанным условием NVD." if direct else
                         "Точный CPE выпуска Linux связан с условием CVE через NVD CPE и NVD CPE Match."})
    return {**result, "status": "evaluated", "revision": revision["revision_label"], "coverage": revision["coverage"],
            "findings": findings}
