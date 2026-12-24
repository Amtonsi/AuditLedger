"""Представления только для чтения неизменяемых ревизий каталогов и материалов проекта."""

import re
from urllib.parse import urlencode, urlsplit

from fastapi import HTTPException
from psycopg.types.json import Jsonb

from . import remediation
from .sources import bdu


FIELDS = {
    "product": "Продукт",
    "version": "Версия или граница диапазона",
    "platform": "Платформа",
    "severity": "Уровень опасности",
    "vector": "Вектор CVSS",
    "cwe": "CWE",
    "published": "Дата публикации",
    "repair": "Исправление и меры защиты",
}
NAMES = {"bdu": "БДУ ФСТЭК", "bda": "БДА АСУ ТП", "cve": "CVE Program",
         "nvd-cve": "NVD CVE", "nvd-cpe": "NVD CPE", "nvd-match": "NVD CPE Match"}
KINDS = {"vulnerability": "Уязвимость", "industrial_software_vulnerability": "ПО и промышленные протоколы",
         "configuration_weakness": "Слабость конфигурации", "web_application_weakness": "Слабость веб-приложения"}
IDENTIFIER = re.compile(r"(?<![\w-])(?:CVE-[0-9]{4}-[0-9]{4,19}|BDU:[0-9]{4}-[0-9]{1,12}|"
                        r"BDA:(?:[CW][0-9]{3,12}|[0-9]{4}-[0-9]{1,12}))(?![\w-])")


def bdu_field(name):
    return f'$.fields[*] ? (@.name == "{name}")'


def xml_child(path, name):
    return f'{path}.children[*] ? (@.name == "{name}")'


CNA = '$.containers[*] ? (@.origin == "cna").data'
CVE_AFFECTED = f"{CNA}.affected[*]"
CVE_GROUPS = "$.containers[*].data"
METRICS = tuple(f"{CVE_GROUPS}.metrics[*].{variant}" for variant in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"))
BDU_PRODUCTS = f"{bdu_field('vulnerable_software')}.children[*]"
PLATFORM = bdu_field("environment") + ".children[*]"
PATHS = {
    "bdu": {
        "product": (xml_child(BDU_PRODUCTS, "name") + ".text",),
        "version": (xml_child(BDU_PRODUCTS, "version") + ".text",),
        "platform": (xml_child(BDU_PRODUCTS, "platform") + ".text",
                     *(xml_child(PLATFORM, name) + ".text" for name in ("name", "platform"))),
        "severity": (bdu_field("severity") + ".text",),
        "vector": (xml_child(bdu_field("cvss"), "vector") + ".text",),
        "cwe": (xml_child(bdu_field("cwes") + ".children[*]", "identifier") + ".text",),
        "published": (bdu_field("publication_date") + ".text",),
        "repair": tuple(bdu_field(name) + ".text" for name in ("solution", "fix_status", "vul_elimination")),
        "description": (bdu_field("description") + ".text",),
        "references": (bdu_field("identifiers") + ".children[*].text",
                       bdu_field("identifiers") + ".children[*].attributes.link", bdu_field("sources") + ".text"),
    },
    "bda": {
        "product": ("$.fields.equipments[*].title",),
        "version": ("$.fields.software_versions[*].title",),
        "platform": ("$.fields.hardware_platforms[*].title",),
        "severity": ("$.fields.vulnerability_severity_levels.title",),
        "vector": ("$.fields.cvssv3_vector", "$.fields.cvssv2_vector"),
        "cwe": ('$.relationships[*].to',),
        "published": ("$.fields.publication_at",),
        "repair": ("$.fields.repair_information", "$.fields.possible_mitigation_measure"),
        "description": ("$.description",),
        "references": ("$.relationships[*].from", "$.relationships[*].to", "$.fields.source_links"),
    },
    "cve": {
        "product": (f"{CVE_AFFECTED}.product",),
        "version": tuple(f"{CVE_AFFECTED}.versions[*].{key}" for key in ("version", "lessThan", "lessThanOrEqual")),
        "platform": (f"{CVE_AFFECTED}.platforms[*]",),
        "severity": tuple(metric + ".baseSeverity" for metric in METRICS),
        "vector": tuple(metric + ".vectorString" for metric in METRICS),
        "cwe": (f"{CVE_GROUPS}.problemTypes[*].descriptions[*].cweId",),
        "published": ("$.metadata.datePublished",),
        "repair": tuple(f"{CVE_GROUPS}.{key}[*].value" for key in ("solutions", "workarounds")),
        "description": (f"{CNA}.descriptions[*].value", f"{CNA}.rejectedReasons[*].value"),
        "references": (f"{CVE_GROUPS}.references[*].url", f"{CVE_GROUPS}.references[*].name"),
    },
}
SEVERITIES = {
    "critical": ("critical", "критичес"),
    "high": ("high", "высок"),
    "medium": ("medium", "средн", "умеренн"),
    "low": ("low", "низк"),
    "none": ("none",),
}
SEVERITY_LABELS = dict(zip(SEVERITIES, ("Критический", "Высокий", "Средний", "Низкий", "Отсутствует")))
PRODUCT_FIELDS = {
    "cve": (CVE_AFFECTED, {field: tuple("$" + path[len(CVE_AFFECTED):] for path in PATHS["cve"][field])
                           for field in ("product", "version", "platform")}),
    "bdu": (BDU_PRODUCTS, {field: tuple("$" + path[len(BDU_PRODUCTS):] for path in PATHS["bdu"][field])
                           for field in ("product", "version")}),
}
LOWER_RU = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"


def url(path, **params):
    query = urlencode({key: value for key, value in params.items() if value is not None and value != ""})
    return f"{path}?{query}" if query else path


def source(db, name):
    result = db.execute("SELECT * FROM catalog_sources WHERE name = %s", (name,)).fetchone()
    if result is None:
        raise HTTPException(404, "Источник не найден")
    return result


def revision_info(db, name, revision):
    if revision is None:
        return None
    result = db.execute("""
        SELECT id, record_count, coverage, revision_label, signer_sha256, created_at
        FROM catalog_revisions WHERE source = %s AND id = %s
    """, (name, revision)).fetchone()
    if result is None:
        raise HTTPException(404, "Редакция не найдена")
    return result


def title(record):
    doc = record["normalized"]
    for group in doc.get("containers", ()):
        if group["origin"] == "cna":
            data = group["data"]
            return (data.get("title") or next((row["value"] for row in data.get("descriptions", ())), None)
                    or next((row["value"] for row in data.get("rejectedReasons", ())), None))
    return doc.get("title") or doc.get("name") or doc.get("vulnStatus") or doc.get("state")


def text_match(expression, value):
    value = value.lower()
    folded = f"lower({expression})"
    if any(char in LOWER_RU for char in value):
        # В некоторых установках PostgreSQL используется локаль C, в которой сравнение без учёта регистра работает только для ASCII.
        folded = f"translate({folded}, '{LOWER_RU.upper()}', '{LOWER_RU}')"
    return f"strpos({folded}, %s) > 0", value


def predicates(name, filters):
    criteria, args = [], []
    if identifier := filters.get("identifier"):
        criteria.append("external_id ^@ %s")
        args.append(identifier.upper())
    if kind := filters.get("kind"):
        criteria.append("kind = %s")
        args.append(kind)
    paths = PATHS.get(name, {})
    group_path, group_fields = PRODUCT_FIELDS.get(name, (None, {}))
    grouped = [field for field in group_fields if filters.get(field)]
    if len(grouped) > 1:
        grouped_criteria, grouped_args = [], [group_path]
        for field in grouped:
            match, value = text_match("v.val #>> '{}'", filters[field])
            conditions = [f"""EXISTS (SELECT FROM jsonb_path_query(product.val, %s::jsonpath) AS v(val)
                              WHERE {match})"""
                          for _ in group_fields[field]]
            grouped_criteria.append("(" + " OR ".join(conditions) + ")")
            for path in group_fields[field]:
                grouped_args.extend((path, value))
        criteria.append("EXISTS (SELECT FROM jsonb_path_query(normalized, %s::jsonpath) AS product(val) WHERE "
                        + " AND ".join(grouped_criteria) + ")")
        args.extend(grouped_args)
    else:
        grouped = []
    for field in ("product", "version", "platform", "severity", "vector", "cwe", "since", "until"):
        value = filters.get(field)
        if not value or field in grouped:
            continue
        alternatives = paths.get("published" if field in {"since", "until"} else field)
        if not alternatives:
            raise HTTPException(422, "Этот фильтр недоступен для выбранного источника")
        if field in {"since", "until"}:
            operator = ">=" if field == "since" else "<="
            condition = f"""(CASE
                   WHEN (x.val #>> '{{}}') ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}' THEN left(x.val #>> '{{}}', 10)
                   WHEN (x.val #>> '{{}}') ~ '^[0-9]{{2}}[.][0-9]{{2}}[.][0-9]{{4}}$'
                       THEN right(x.val #>> '{{}}', 4) || '-' || substr(x.val #>> '{{}}', 4, 2) || '-' || left(x.val #>> '{{}}', 2)
               END) {operator} %s"""
            values = [value.isoformat()]
        elif field == "severity":
            conditions, values = zip(*(text_match("x.val #>> '{}'", label) for label in SEVERITIES[value]))
            condition = " OR ".join(conditions)
        elif field == "cwe":
            condition = "upper(x.val #>> '{}') = %s"
            values = [value.upper()]
        else:
            condition, value = text_match("x.val #>> '{}'", value)
            values = [value]
        criteria.append("(" + " OR ".join(
            f"EXISTS (SELECT FROM jsonb_path_query(normalized, %s::jsonpath) x(val) WHERE {condition})"
            for _ in alternatives
        ) + ")")
        for path in alternatives:
            args.extend((path, *values))
    return criteria, args


def page(db, name, limit, after, revision, filters=None):
    src = source(db, name)
    info = revision_info(db, name, revision or src["active_revision"])
    clauses, values = predicates(name, filters or {})
    if clauses:
        db.execute("SET LOCAL statement_timeout = '45s'")
    where = " AND ".join(["revision_id = %s", "external_id > %s", *clauses])
    records = db.execute(f"""
        SELECT external_id, kind, original_name, normalized, sha256 FROM catalog_records
        WHERE {where} ORDER BY external_id LIMIT %s
    """, (info["id"] if info else None, after, *values, limit + 1)).fetchall()
    return {"source": src, "revision": info, "records": records[:limit],
            "next_after": records[limit - 1]["external_id"] if len(records) > limit else None}


def metadata(db, name, normalized, keys):
    paths = PATHS.get(name, {})
    path_rows = [(field, path) for field in keys for path in paths.get(field, ())]
    if not path_rows:
        return {}
    rows = db.execute("""
        SELECT field, item.val #>> '{}' AS value
        FROM unnest(%s::text[], %s::text[]) WITH ORDINALITY AS p(field, path, seq)
        CROSS JOIN LATERAL jsonb_path_query(%s::jsonb, p.path::jsonpath)
            WITH ORDINALITY AS item(val, idx)
        WHERE jsonb_typeof(item.val) = 'string'
        ORDER BY seq, idx
    """, (*map(list, zip(*path_rows)), Jsonb(normalized))).fetchall()
    fields = {}
    for row in rows:
        value = row["value"].strip()
        if value:
            fields.setdefault(row["field"], {})[value] = None
    return {field: list(values) for field, values in fields.items()}


def safe_link(value):
    if not isinstance(value, str) or len(value) > 2048 or re.search(r"[\s\\\x00-\x1f]", value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme in ("http", "https") and parts.hostname and not parts.username and not parts.password:
            return value
    except ValueError:
        return None
    return None


def related_records(db, name, external_id, explicit):
    active = {row["name"]: row["active_revision"] for row in db.execute("""
        SELECT name, active_revision FROM catalog_sources
        WHERE name IN ('bdu', 'bda', 'cve') AND active_revision IS NOT NULL
    """).fetchall()}
    lookups, args = [], []
    if identifiers := sorted(explicit):
        for source_name, revision_id in active.items():
            lookups.append("""
                SELECT %s::text AS source, revision_id, external_id, normalized->>'title' AS title
                FROM catalog_records WHERE revision_id = %s AND external_id = ANY(%s::text[])
            """)
            args.extend((source_name, revision_id, identifiers))
    if bda_revision := active.get("bda"):
        lookups.append("""
            SELECT 'bda'::text AS source, revision_id, external_id, normalized->>'title' AS title
            FROM catalog_records WHERE revision_id = %s AND external_id <> %s
            AND (normalized->'relationships' @> %s::jsonb OR normalized->'relationships' @> %s::jsonb)
        """)
        args.extend((bda_revision, external_id, Jsonb([{"from": external_id}]), Jsonb([{"to": external_id}])))
    if name == "cve" and (bdu_revision := active.get("bdu")):
        lookups.append("""
            SELECT 'bdu'::text AS source, revision_id, external_id, normalized->>'title' AS title
            FROM catalog_records WHERE revision_id = %s
            AND jsonb_path_exists(normalized, %s::jsonpath, jsonb_build_object('ref', %s::text))
        """)
        args.extend((bdu_revision, bdu_field("identifiers") +
                     '.children[*] ? (@.name == "identifier" && @.attributes.type == "CVE" && @.text == $ref)',
                     external_id))
    if not lookups:
        return []
    return db.execute(" UNION ".join(lookups) + " ORDER BY source, external_id LIMIT 100", args).fetchall()


def detail(db, name, revision, external_id, user_id):
    source(db, name)
    info = revision_info(db, name, revision)
    row = db.execute("""
        SELECT r.*, d.upstream_url FROM catalog_records r
        JOIN catalog_documents d USING (revision_id, original_name)
        WHERE r.revision_id = %s AND r.external_id = %s
    """, (revision, external_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Запись не найдена")
    fields = metadata(db, name, row["normalized"], (*FIELDS, "description", "references"))
    references = fields.pop("references", [])
    explicit = {match.group() for item in references for match in IDENTIFIER.finditer(item)}
    if name == "bdu":
        explicit = set(bdu.recorded_cves(row["normalized"]))
    explicit.discard(external_id)
    related = related_records(db, name, external_id, explicit)
    links = dict.fromkeys(filter(None, map(safe_link, [row["normalized"].get("url"), *references, row["upstream_url"]])))
    resolved = {item["external_id"] for item in related}
    return {"row": row, "revision": info, "fields": fields, "title": title(row), "links": list(links)[:25],
            "related": related, "unlinked": sorted(explicit - resolved)[:100],
            "nodes": remediation.evidence(db, user_id, revision, external_id)}


def compare(db, name, baseline, current, after, kind, limit=40):
    src = source(db, name)
    revisions = db.execute("""
        SELECT id, revision_label, coverage, created_at FROM catalog_revisions
        WHERE source = %s ORDER BY created_at DESC, id DESC
    """, (name,)).fetchall()
    current = current or src["active_revision"]
    newer = revision_info(db, name, current)
    if baseline is None and newer:
        baseline = next((r["id"] for r in revisions
                         if (r["created_at"], r["id"]) < (newer["created_at"], newer["id"])), None)
    older = revision_info(db, name, baseline)
    result = {"revisions": revisions, "older": older, "newer": newer}
    if not older or not newer:
        return result
    if (older["created_at"], older["id"]) >= (newer["created_at"], newer["id"]):
        return {**result, "error": "Выберите две разные редакции в порядке их загрузки."}
    db.execute("SET LOCAL statement_timeout = '45s'")
    delta = """
        WITH old AS (SELECT external_id, sha256 FROM catalog_records WHERE revision_id = %s {cursor}),
             new AS (SELECT external_id, sha256 FROM catalog_records WHERE revision_id = %s {cursor}),
             changes AS (
                SELECT external_id, CASE WHEN old.sha256 IS NULL THEN 'added'
                    WHEN new.sha256 IS NULL THEN 'absent' ELSE 'changed' END AS status
                FROM old FULL OUTER JOIN new USING (external_id)
                WHERE old.sha256 IS DISTINCT FROM new.sha256
             )
    """
    counts = db.execute(delta.format(cursor="") + "SELECT status, count(*) FROM changes GROUP BY status",
                        (baseline, current)).fetchall()
    rows = db.execute(delta.format(cursor="AND external_id > %s") + """
        , selected AS (
            SELECT * FROM changes WHERE (%s = '' OR status = %s) ORDER BY external_id LIMIT %s
        )
        SELECT s.*, o.normalized AS before, n.normalized AS after
        FROM selected s
        LEFT JOIN catalog_records o ON o.revision_id = %s AND o.external_id = s.external_id
        LEFT JOIN catalog_records n ON n.revision_id = %s AND n.external_id = s.external_id
        ORDER BY s.external_id
    """, (baseline, after, current, after, kind, kind, limit + 1, baseline, current)).fetchall()
    for row in rows[:limit]:
        row["title"] = title({"normalized": row["after"] or row["before"]})
        if row["status"] == "changed":
            keys = ("repair", "severity", "vector")
            before = metadata(db, name, row["before"], keys)
            after_fields = metadata(db, name, row["after"], keys)
            row["edits"] = [FIELDS[key] for key in keys if set(before.get(key, ())) != set(after_fields.get(key, ()))]
    return {**result, "counts": {row["status"]: row["count"] for row in counts}, "changes": rows[:limit],
            "next_after": rows[limit - 1]["external_id"] if len(rows) > limit else None}
