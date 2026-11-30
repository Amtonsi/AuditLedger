"""Conservative fallback for a literal Linux OS CPE reported by the node."""

import re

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


def matches(record, cpe):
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
        if any(entry.get("vulnerable") is True and entry.get("criteria") == cpe
               and not VERSION_CONSTRAINTS.intersection(entry) for entry in objects(node.get("cpeMatch"))):
            return True
    return False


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
            criteria = {"criteria": cpe, "vulnerable": True}
            configuration = {"configurations": [{"nodes": [{"cpeMatch": [criteria]}]}]}
            documents = db.execute("""
                SELECT external_id, normalized FROM catalog_records WHERE revision_id = %s AND kind = 'vulnerability'
                AND normalized @> %s ORDER BY external_id
            """, (revision["id"], Jsonb(configuration))).fetchall()
            db.execute("SELECT set_config('statement_timeout', %s, true)", (old_timeout,))
    except Error:
        return result
    return {**result, "status": "evaluated", "revision": revision["revision_label"], "coverage": revision["coverage"],
            "findings": [{"id": row["external_id"], "status": "probable", "source": "nvd-cve",
                          "reason": "Точный CPE выпуска Linux совпадает с записанным условием NVD."}
                         for row in documents if CVE_ID.fullmatch(row["external_id"]) and matches(row["normalized"], cpe)]}
