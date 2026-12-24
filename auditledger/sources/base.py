import json
from dataclasses import dataclass
from math import isfinite


class CatalogError(ValueError):
    """Входные данные каталога не прошли проверку или не были получены."""


@dataclass(frozen=True)
class Record:
    external_id: str
    kind: str
    data: dict


def json_document(data):
    def reject(value):
        raise CatalogError(f"Unexpected JSON constant: {value}")

    def finite_float(value):
        number = float(value)
        if not isfinite(number):
            raise CatalogError("JSON number is outside the supported range")
        return number

    def unique(items):
        obj = {}
        for key, value in items:
            if key in obj:
                raise CatalogError("Duplicate JSON property")
            obj[key] = value
        return obj

    try:
        return json.loads(data, parse_constant=reject, parse_float=finite_float, object_pairs_hook=unique)
    except CatalogError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CatalogError("Unreadable JSON document") from exc
