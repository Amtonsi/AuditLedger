import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from uuid import UUID

from .base import CatalogError, Record, json_document


BASE = "https://services.nvd.nist.gov/rest/json"
FEEDS = {
    "nvd-cve": ("cves", "vulnerabilities", "cve", "id", "vulnerability"),
    "nvd-cpe": ("cpes", "products", "cpe", "cpeNameId", "cpe"),
    "nvd-match": ("cpematch", "matchStrings", "matchString", "matchCriteriaId", "cpe_match"),
}


def page(source, data):
    doc = json_document(data)
    collection = FEEDS[source][1]
    if not isinstance(doc, dict) or doc.get("version") != "2.0" or not isinstance(doc.get(collection), list):
        raise CatalogError("Unsupported or malformed NVD API response")
    if (any(type(doc.get(name)) is not int or doc[name] < 0 for name in
            ("startIndex", "resultsPerPage", "totalResults"))
            or len(doc[collection]) != doc["resultsPerPage"]
            or doc["startIndex"] + doc["resultsPerPage"] > doc["totalResults"]):
        raise CatalogError("Inconsistent NVD pagination")
    return doc


def parse(source, data):
    doc = page(source, data)
    _, collection, wrapper, key, kind = FEEDS[source]
    for record in doc[collection]:
        if not isinstance(record, dict) or not isinstance(record.get(wrapper), dict):
            raise CatalogError("Malformed NVD record wrapper")
        content = record[wrapper]
        external = content.get(key)
        if not isinstance(external, str):
            raise CatalogError("NVD record lacks an external identifier")
        if kind == "vulnerability":
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", external):
                raise CatalogError("Invalid NVD CVE identifier")
        else:
            try:
                external = str(UUID(external))
            except ValueError as exc:
                raise CatalogError("Invalid NVD CPE or matching identifier") from exc
        yield Record(external, kind, content)


def documents(source, get, *, pages, size, pace, recent=False):
    offset = 0
    total = None
    endpoint = FEEDS[source][0]
    period = {}
    if recent:
        end = datetime.now(timezone.utc)
        period = {"lastModStartDate": (end - timedelta(days=7)).isoformat(timespec="seconds"),
                  "lastModEndDate": end.isoformat(timespec="seconds")}
    for number in range(pages):
        if number:
            pace()
        params = {"resultsPerPage": size, "startIndex": offset, **period}
        url = f"{BASE}/{endpoint}/2.0?{urlencode(params)}"
        data = get(url)
        current = page(source, data)
        if total is None:
            total = current["totalResults"]
        count = current["resultsPerPage"]
        if current["startIndex"] != offset or current["totalResults"] != total or not 0 < count <= size:
            raise CatalogError("NVD page sequence changed during download")
        yield (f"page-{offset:09d}.json", url, data)
        offset += count
        if offset == total:
            break
