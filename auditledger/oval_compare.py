"""Сравнивает нормализованные результаты OVAL, не считая отсутствие материалов устранением проблемы."""

import re
from collections import Counter, defaultdict
from datetime import datetime

from .oval import is_vulnerability


LABELS = {
    "introduced": ("detected", "Появилось"),
    "persistent": ("affected", "Осталось"),
    "resolved": ("completed", "Устранено"),
    "inconclusive": ("unknown", "Недостаточно данных"),
    "clear": ("not_detected", "Отсутствовало в обоих отчётах"),
    "not_applicable": ("not_applicable", "Неприменимо в обоих отчётах"),
}
CONFIRMED = {
    ("false", "true"): "introduced",
    ("true", "true"): "persistent",
    ("true", "false"): "resolved",
    ("false", "false"): "clear",
    ("not applicable", "not applicable"): "not_applicable",
}
REASONS = {
    "version": "В отчётах разные версии определения.",
    "ambiguous": "У определения несколько версий. Однозначное сопоставление невозможно.",
    "missing": "Определение отсутствует в одном из отчётов.",
    "result": "Проверки не дали сопоставимых результатов.",
    "chronology": "Факты сравниваемого отчёта собраны раньше базового. Выберите отчёты в порядке сбора.",
    "catalogs": "Редакции определений OVAL различаются. Для подтверждения нужна оценка по одной редакции.",
    "same_snapshot": "Две оценки одного исходного снимка дали разные результаты. Для подтверждения изменения нужен новый снимок узла.",
}


def by_definition(report):
    grouped = defaultdict(dict)
    for row in report["results"]:
        if not is_vulnerability(row):
            continue
        grouped[row["id"], row["instance"]][row["version"]] = row
    return grouped


def pairs(older, newer):
    for version in sorted(older.keys() & newer.keys()):
        yield older[version], newer[version], ""
    left = sorted(older.keys() - newer.keys())
    right = sorted(newer.keys() - older.keys())
    if len(left) == len(right) == 1:
        yield older[left[0]], newer[right[0]], "version"
    else:
        for version in left:
            yield older[version], None, "ambiguous" if right else "missing"
        for version in right:
            yield None, newer[version], "ambiguous" if left else "missing"


def aware_timestamp(stamp):
    try:
        value = stamp if isinstance(stamp, datetime) else datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return None
    return value if value.tzinfo is not None else None


def evidence_time(report):
    evaluation = report.get("evaluation", {})
    stamp = evaluation.get("facts_at") if "facts_sha256" in evaluation else report.get("completed_at")
    return aware_timestamp(stamp)


def compare(baseline, current):
    older, newer = by_definition(baseline), by_definition(current)
    first_time, second_time = evidence_time(baseline), evidence_time(current)
    reversed_dates = first_time is not None and second_time is not None and second_time < first_time
    first_rules, second_rules = (report.get("evaluation", {}).get("definitions_sha256") for report in (baseline, current))
    changed_rules = first_rules and second_rules and first_rules != second_rules
    first_facts, second_facts = (report.get("evaluation", {}).get("facts_sha256") for report in (baseline, current))
    # A targeted recheck can add evidence to the same original snapshot.
    same_snapshot = (isinstance(first_facts, str) and isinstance(second_facts, str)
                     and re.fullmatch(r"[0-9a-fA-F]{64}", first_facts)
                     and first_facts.lower() == second_facts.lower())
    change_reason = ("chronology" if reversed_dates else "catalogs" if changed_rules else
                     "same_snapshot" if same_snapshot else None)
    rows = []
    for identifier, instance in sorted(older.keys() | newer.keys()):
        for before, after, reason in pairs(older.get((identifier, instance), {}),
                                           newer.get((identifier, instance), {})):
            status = "inconclusive"
            if not reason:
                status = CONFIRMED.get((before["result"], after["result"]), status)
                if status == "inconclusive":
                    reason = "result"
                elif status in ("introduced", "resolved") and change_reason:
                    status, reason = "inconclusive", change_reason
            related = [item for item in (after, before) if item is not None]
            rows.append({
                "id": identifier, "instance": instance, "before": before, "after": after,
                "title": next((item["title"] for item in related if item["title"]), ""),
                "references": sorted({ref for item in related for ref in item["references"]}),
                "status": status, "reason": reason,
            })
    order = {status: index for index, status in enumerate(LABELS)}
    rows.sort(key=lambda row: order[row["status"]])
    return rows, Counter(row["status"] for row in rows)
