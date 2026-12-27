"""Импортирует стандартные результаты OVAL 5 без выполнения определений и проверок."""

import re
from collections import Counter
from ipaddress import ip_address
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException

from .sources.base import CatalogError


MAX_UPLOAD = 240 * 1024
MAX_RESULTS_FILE = 16 * 1024 * 1024
MAX_DEFINITIONS_FILE = 160 * 1024 * 1024
MAX_DEFINITIONS = 80_000
POLICY_CLASSES = {"patch": "Применимость исправления", "compliance": "Требование конфигурации"}
POLICY_RESULT_LABELS = {
    "true": "Условие выполнено", "false": "Условие не выполнено", "unknown": "Недостаточно данных",
    "error": "Ошибка проверки", "not evaluated": "Проверка пропущена", "not applicable": "Неприменимо",
}
RESULT_LABELS = {
    "true": ("detected", "Условие уязвимости выполнено"),
    "false": ("not_detected", "Условие уязвимости не выполнено"),
    "unknown": ("unknown", "Недостаточно данных"),
    "error": ("error", "Ошибка проверки"),
    "not evaluated": ("skipped", "Проверка пропущена"),
    "not applicable": ("not_applicable", "Неприменимо"),
}
EVALUATION_REASONS = {
    "command": "Требуется исполнение команды",
    "unsupported": "Операция или форма правила вне поддерживаемого набора",
    "collection": "Статус сбора или наличия объекта",
    "comparison": "Сравнение со значением из снимка",
    "unknown.comparison": "Для сравнения не хватило данных. Проверьте наличие, формат и доступность нужного поля.",
    "unknown.collection": "Статус сбора не позволяет сделать вывод. Проверьте полноту данных и состояние элементов.",
    "test_missing": "Тест отсутствует в определениях",
    "object_missing": "В снимке нет записи об объекте этой версии. Отсутствие объекта на узле не подтверждено.",
    "item_missing": "Элемент характеристик отсутствует или другого типа",
    "state_missing": "Искомое состояние отсутствует в определениях",
    "variable_binding": "Связь с переменной OVAL не подтверждена",
    "standard_oval": "Тест требует внешнего движка OVAL",
}
NS = {
    "r": "http://oval.mitre.org/XMLSchema/oval-results-5",
    "d": "http://oval.mitre.org/XMLSchema/oval-definitions-5",
    "s": "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5",
    "c": "http://oval.mitre.org/XMLSchema/oval-common-5",
}
DEFINITION_ID = re.compile(r"oval:[a-zA-Z0-9._-]{1,110}:def:[1-9][0-9]{0,17}")
TEST_ID = re.compile(r"oval:[a-zA-Z0-9._-]{1,110}:tst:[1-9][0-9]{0,17}")
POSITIVE = re.compile(r"[1-9][0-9]{0,17}")
REFERENCE = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,19}|BDU:[0-9]{4}-[0-9]{1,12})")


def label(value, length=160):
    return " ".join((value or "").split())[:length]


def addresses(info):
    if info is None:
        return []
    result = set()
    for interface in info.findall("s:interfaces/s:interface", NS):
        for tag in ("s:ip_address", "s:ipv6_address"):
            for entry in interface.findall(tag, NS):
                try:
                    result.add(str(ip_address((entry.text or "").strip())))
                except ValueError:
                    pass
    return sorted(result)


def definition_metadata(root, definitions_root=None):
    records = {}
    definitions = (root.findall("d:oval_definitions/d:definitions/d:definition", NS) if definitions_root is None
                   else definitions_root.findall("d:definitions/d:definition", NS))
    if len(definitions) > MAX_DEFINITIONS:
        raise CatalogError("Слишком много определений OVAL.")
    for item in definitions:
        key = (item.get("id", ""), item.get("version", ""))
        if key in records:
            raise CatalogError("Вложенное определение OVAL повторяется.")
        metadata = item.find("d:metadata", NS)
        references = set()
        additional = {}
        if metadata is not None:
            for reference in metadata.findall("d:reference", NS):
                ref_id = reference.get("ref_id", "")
                if REFERENCE.fullmatch(ref_id):
                    references.add(ref_id)
                    if len(references) >= 16:
                        break
            for field, name, limit in (
                ("description", "d:description", 2400), ("remediation", "d:bdu/d:remediation", 2400),
                ("severity", "d:bdu/d:severity", 40),
            ):
                if value := label(metadata.findtext(name, namespaces=NS), limit):
                    additional[field] = value
            for field in ("cvssv40", "cvssv31", "cvssv30", "cvssv20"):
                if vector := label(metadata.findtext(f"d:bdu/d:{field}", namespaces=NS), 256):
                    additional["cvss"] = vector
                    break
            products = list(dict.fromkeys(label(node.text) for node in metadata.findall("d:affected/d:product", NS)
                                         if label(node.text)))
            if products:
                additional["products"] = products[:16]
        records[key] = {"class": item.get("class"), "title": label(item.findtext("d:metadata/d:title", namespaces=NS)),
                        "references": sorted(references), **additional}
    return records


def system_metadata(info):
    return {
        "host": label(info.findtext("s:primary_host_name", namespaces=NS)) if info is not None else "",
        "os": label(info.findtext("s:os_name", namespaces=NS)) if info is not None else "",
        "addresses": addresses(info),
    }


def is_vulnerability(row):
    """Stored vulnerability results historically have no explicit class."""
    return row.get("class", "vulnerability") == "vulnerability"


def parse(data, definitions_root=None):
    if not 0 < len(data) <= MAX_RESULTS_FILE:
        raise CatalogError("Файл OVAL Results пуст или превышает 16 МиБ.")
    try:
        root = fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ParseError, DefusedXmlException, ValueError, LookupError) as exc:
        raise CatalogError("Не удалось прочитать безопасный XML отчёта OVAL Results.") from exc
    result_ns = f"{{{NS['r']}}}"
    if root.tag != result_ns + "oval_results":
        raise CatalogError("Ожидается XML отчёта OVAL Results 5.")

    def container(parent, name):
        # A namespace-filtered path would silently skip an empty or foreign sibling.
        matches = [child for child in parent if child.tag.rpartition("}")[2] == name]
        if len(matches) != 1 or matches[0].tag != result_ns + name:
            if name == "system":
                raise CatalogError("Для привязки к проекту отчёт OVAL должен описывать один узел.")
            raise CatalogError(f"В отчёте OVAL требуется один раздел {name} в пространстве имён Results.")
        return matches[0]

    collection = container(root, "results")
    system = container(collection, "system")
    definitions = container(system, "definitions")
    if not 1 <= len(definitions) <= MAX_DEFINITIONS:
        raise CatalogError("В отчёте должно быть от 1 до 80 000 результатов OVAL.")
    # Only Results elements belong to this path. Embedded Definitions metadata
    # may legitimately contain the same local names in its own namespace.
    containers = {node.tag: node for node in (root, collection, system, definitions)}
    row_tag = result_ns + "definition"
    row_count = 0
    for node in root.iter():
        if node.tag in containers and node is not containers[node.tag]:
            raise CatalogError("В отчёте OVAL обнаружен дополнительный раздел результатов.")
        if node.tag == row_tag:
            row_count += 1
    if row_count != len(definitions) or any(item.tag != row_tag for item in definitions):
        raise CatalogError("В отчёте OVAL есть посторонняя или скрытая строка результата.")
    metadata = definition_metadata(root, definitions_root)
    info = system.find("s:oval_system_characteristics/s:system_info", NS)
    results, policies, counts, seen = [], [], Counter(), set()
    result_fields = {"definition_id", "version", "variable_instance", "result", "class"}
    for item in definitions:
        if any(key.startswith("{") and key.rpartition("}")[2] in result_fields for key in item.attrib):
            raise CatalogError("Неоднозначные атрибуты результата OVAL.")
        identifier, version = item.get("definition_id", ""), item.get("version", "")
        instance, result = item.get("variable_instance", "1"), item.get("result", "")
        if (not DEFINITION_ID.fullmatch(identifier) or not POSITIVE.fullmatch(version)
                or not POSITIVE.fullmatch(instance) or result not in RESULT_LABELS):
            raise CatalogError("В отчёте есть некорректный идентификатор, версия или результат OVAL.")
        key = (identifier, version, instance)
        if key in seen:
            raise CatalogError("Один и тот же экземпляр определения OVAL указан дважды.")
        seen.add(key)
        details = metadata.get((identifier, version), {})
        classified = item.get("class")
        if classified and details.get("class") and classified != details["class"]:
            raise CatalogError("Класс результата OVAL расходится с определением.")
        classified = classified or details.get("class")
        if classified != "vulnerability":
            counts["non_vulnerability" if classified else "unclassified"] += 1
        else:
            counts[result] += 1
        tests = []
        for test in item.iter(f"{{{NS['r']}}}criterion"):
            test_id, test_result = test.get("test_ref", ""), test.get("result", "")
            if TEST_ID.fullmatch(test_id) and test_result in RESULT_LABELS:
                tests.append({"id": test_id, "result": test_result})
                if len(tests) >= 8:
                    break
        row = {
            "id": identifier, "version": version, "instance": instance, "result": result,
            "title": details.get("title", ""), "references": details.get("references", []), "tests": tests,
        }
        if classified != "vulnerability":
            row["class"] = classified or "unclassified"
        if result == "true":
            row.update({field: details[field] for field in ("description", "remediation", "severity", "cvss", "products")
                        if field in details})
        if classified in POLICY_CLASSES:
            policies.append({**row, "class": classified, "class_label": POLICY_CLASSES[classified],
                             "label": POLICY_RESULT_LABELS[result]})
        else:
            results.append(row)
    return {
        **system_metadata(info),
        "engine": label(root.findtext("r:generator/c:product_name", namespaces=NS)),
        "completed_at": label(root.findtext("r:generator/c:timestamp", namespaces=NS), 64),
        "schema": label(root.findtext("r:generator/c:schema_version", namespaces=NS), 40),
        "total": len(definitions), "counts": dict(counts), "results": results, "policy_results": policies,
    }


def validate_node(report, platform, expected_hostname=None, asset=""):
    if expected_hostname and expected_hostname.casefold() != report["host"].casefold():
        raise CatalogError("Имя узла в XML не совпадает с настройкой источника.")
    name = report["os"].casefold()
    reported = ("windows" if re.search(r"\bwindows\b", name) else
                "linux" if re.search(r"\blinux\b", name) else None)
    if reported and reported != platform:
        raise CatalogError("Платформа в XML не соответствует выбранному узлу.")
    try:
        address = str(ip_address(asset))
    except ValueError:
        return
    if report["addresses"] and address not in report["addresses"]:
        raise CatalogError("IP источника отсутствует среди адресов, указанных в OVAL.")
