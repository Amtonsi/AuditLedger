import json
from dataclasses import dataclass


class CatalogError(ValueError):
    """Catalog input failed validation or retrieval."""


@dataclass(frozen=True)
class Record:
    external_id: str
    kind: str
    data: dict


def json_document(data):
    def reject(value):
        raise CatalogError(f"Unexpected JSON constant: {value}")

    def unique(items):
        obj = {}
        for key, value in items:
            if key in obj:
                raise CatalogError("Duplicate JSON property")
            obj[key] = value
        return obj

    try:
        return json.loads(data, parse_constant=reject, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CatalogError("Unreadable JSON document") from exc
