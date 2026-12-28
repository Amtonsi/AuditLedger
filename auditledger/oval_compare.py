"""Сравнивает нормализованные результаты OVAL, не считая отсутствие материалов устранением проблемы."""

import re
from calendar import monthrange
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .answer_quality import AnswerQuality
from .oval import DEFINITION_ID, POLICY_CLASSES, POSITIVE, RESULT_LABELS, is_vulnerability
from .oval_profiles import PROFILE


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
    "origin": "Исходный профиль или номер экземпляра не совпадает либо не подтверждён.",
    "duplicate": "Одному экземпляру определения соответствуют несколько записей одной версии.",
    "incomplete": "Состав отчёта или заявленное число результатов не совпадает с полученными строками.",
    "host": "Имена узлов в отчётах не совпадают или указаны некорректно.",
    "invalid": "Некорректный идентификатор, версия или номер экземпляра определения.",
    "version": "В отчётах разные версии определения.",
    "ambiguous": "У определения несколько версий. Однозначное сопоставление невозможно.",
    "missing": "Определение отсутствует в одном из отчётов.",
    "result": "Проверки не дали сопоставимых результатов.",
    "chronology": "Факты сравниваемого отчёта собраны раньше базового. Выберите отчёты в порядке сбора.",
    "catalogs": "Редакции определений OVAL различаются или не подтверждены. Для сравнения нужна одна проверенная редакция.",
    "conflict": "В отчётах с одной контрольной суммой результата записаны разные ответы. Проверьте исходные данные.",
    "same_snapshot": "Две оценки одного исходного снимка дали разные результаты. Для подтверждения изменения нужен новый снимок узла.",
}


def recorded_incomplete(report):
    """Describe a broken report once, outside its per-profile answer counts."""
    fields = (report.get("results", []), report.get("policy_results", []))
    invalid_rows = any(not isinstance(rows, list) for rows in fields)
    observed = sum(len(rows) for rows in fields if isinstance(rows, list))
    declared = report.get("total")
    if type(declared) is not int or not 0 <= declared < 2**64:
        declared = None
    if not invalid_rows and ("total" not in report or declared == observed):
        return None
    return {"declared": declared, "observed": observed, "invalid_rows": invalid_rows}


def complete_results(report):
    return recorded_incomplete(report) is None


def host_matches(report, expected):
    # Older snapshots can omit the embedded name. A declared name must agree
    # with its parent, even when both reports carry the same incorrect name.
    if "host" not in report:
        return True
    value = report["host"]
    return (isinstance(value, str) and bool(value.strip().rstrip("."))
            and value.strip().rstrip(".").lower() == expected.strip().rstrip(".").lower())


def compatible_hosts(baseline, current):
    if "host" not in baseline or "host" not in current:
        return True  # A standalone legacy report may not record a name.
    return isinstance(current["host"], str) and host_matches(baseline, current["host"])


def result_rows(report):
    for field in ("results", "policy_results"):
        items = report.get(field)
        if isinstance(items, list):
            for row in items:
                if isinstance(row, dict):
                    yield field, row


def by_definition(report):
    # Display instances are renumbered when profiles are merged. A row from
    # a combined report without its origin cannot be joined by that number.
    combined = ("parts" in evaluation(report) or isinstance(report.get("results_sha256"), dict)
                or any("source_profile" in row or "source_instance" in row
                       for _, row in result_rows(report)))
    grouped = defaultdict(lambda: defaultdict(list))
    context = set()
    for field, row in result_rows(report):
        if not isinstance(row.get("id"), str) or not isinstance(row.get("version"), str):
            continue
        profile, instance, valid = "", row.get("instance"), True
        if combined:
            original, name = row.get("source_instance"), row.get("source_profile")
            if (isinstance(name, str) and re.fullmatch(PROFILE, name)
                    and isinstance(original, str) and POSITIVE.fullmatch(original)):
                profile, instance = name, original
            else:
                valid = False
        if not isinstance(instance, str):
            instance, valid = "", False
        key = row["id"], instance, profile, valid
        if field == "results" and is_vulnerability(row):
            grouped[key][row["version"]].append(row)
        else:
            context.add((key, row["version"]))
    return grouped, context


def pairs(older, newer, *, origin_error=False):
    # Preserve every conflicting observation, without pairing by input order.
    left, right = {}, {}
    for version in sorted(older.keys() | newer.keys()):
        first, second = older.get(version, ()), newer.get(version, ())
        if origin_error or len(first) > 1 or len(second) > 1:
            reason = "origin" if origin_error else "duplicate"
            for item in first:
                yield item, None, reason
            for item in second:
                yield None, item, reason
        elif first and second:
            yield first[0], second[0], ""
        elif first:
            left[version] = first[0]
        else:
            right[version] = second[0]
    if len(left) == len(right) == 1:
        yield next(iter(left.values())), next(iter(right.values())), "version"
    else:
        for item in left.values():
            yield item, None, "ambiguous" if right else "missing"
        for item in right.values():
            yield None, item, "ambiguous" if left else "missing"


def evaluation(report):
    meta = report.get("evaluation")
    return meta if isinstance(meta, dict) else {}


def digest(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return value.lower()
    return None


def revisions(report):
    """Per-profile (rules, results) digests. None denotes an unusable declaration."""
    parts = evaluation(report).get("parts")
    declared = report.get("results_sha256")
    result = {}
    for part in parts if isinstance(parts, list) else ():
        if not isinstance(part, dict) or not isinstance(part.get("profile"), str):
            continue
        name = part["profile"]
        rules = digest(part.get("rules_sha256"))
        outputs = digest(part.get("results_sha256"))
        signature = part.get("signature", {"profile": name})
        if (name in result or not rules
                or not isinstance(signature, dict) or signature.get("profile") != name
                or ("results_sha256" in part and not outputs)
                or ("results_sha256" in report and (not isinstance(declared, dict)
                    or not outputs or outputs != digest(declared.get(name))))):
            result[name] = None
        else:
            result[name] = rules, outputs
    return result


def compatible_revisions(baseline, current):
    left, right = (report.get("evaluation", {}) for report in (baseline, current))
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    if "definitions_sha256" not in left and "definitions_sha256" not in right:
        return True  # Two standalone XML reports need not supply a rules digest.
    first = digest(left.get("definitions_sha256"))
    return bool(first and first == digest(right.get("definitions_sha256")))


def _recorded_index(report):
    """Index immutable source keys. Count invalid rows but never pair them."""
    counts, unique = Counter(), {}
    for field in ("results", "policy_results"):
        items = report.get(field)
        for item in items if isinstance(items, list) else ():
            row = item if isinstance(item, dict) else {}
            name = row.get("source_profile")
            profile = name if isinstance(name, str) and re.fullmatch(PROFILE, name) else ""
            counts[profile] += 1
            identifier, original, version = (row.get(f) for f in ("id", "source_instance", "version"))
            if (not profile or not isinstance(identifier, str) or not DEFINITION_ID.fullmatch(identifier)
                    or not isinstance(original, str) or not POSITIVE.fullmatch(original)
                    or not isinstance(version, str) or not POSITIVE.fullmatch(version)):
                continue
            key = profile, identifier, original, version
            kind = row.get("class", "vulnerability")
            answer = row.get("result")
            if (key in unique or not isinstance(kind, str) or not kind
                    or (kind in POLICY_CLASSES) != (field == "policy_results")
                    or not isinstance(answer, str) or answer not in RESULT_LABELS):
                unique[key] = None
            else:
                unique[key] = kind, answer
    if not complete_results(report):
        unique.clear()
    return counts, unique


def recorded_summary(baseline, current, *, comparable, quality=None):
    """Summarize stored Windows answers, independently of BDU/CVE findings."""
    before, left = _recorded_index(baseline)
    after, right = _recorded_index(current)
    old_parts, new_parts = revisions(baseline), revisions(current)
    if quality is None:
        quality = AnswerQuality()
    rows, shared_output = {}, set()
    for profile in sorted(before.keys() | after.keys()):
        rows[profile] = dict(profile=profile, before=before[profile], after=after[profile], matched=0,
                             changed=0, opposite=0, unresolved=0,
                             unpaired_before=before[profile], unpaired_after=after[profile])
        first, second = old_parts.get(profile), new_parts.get(profile)
        if first and second and first[1] and first[1] == second[1]:
            shared_output.add(profile)
    # A single reason owns each excluded row. Never infer a result for a missing side.
    blocked = None
    if not complete_results(baseline) or not complete_results(current):
        blocked = "incomplete"
    elif not before or not after:
        blocked = "missing"
    elif not comparable or not compatible_hosts(baseline, current):
        blocked = "context"
    elif not compatible_revisions(baseline, current):
        blocked = "catalog"
    if blocked:
        quality.exclude(blocked, sum(before.values()), sum(after.values()))
        return list(rows.values())
    valid_left = sum(value is not None for value in left.values())
    valid_right = sum(value is not None for value in right.values())
    quality.exclude("invalid", sum(before.values()) - valid_left, sum(after.values()) - valid_right)
    shared_keys = 0
    for key, old in left.items():
        new = right.get(key)
        if not old or not new:
            continue
        shared_keys += 1
        profile = key[0]
        first, second = old_parts.get(profile), new_parts.get(profile)
        a, b = old[1], new[1]
        if old[0] != new[0]:
            quality.exclude("class", 1, 1)
            continue
        if not first or not second or first[0] != second[0]:
            quality.exclude("profile", 1, 1)
            continue
        if a != b and profile in shared_output:
            quality.exclude("conflict", 1, 1)
            continue
        quality.record(a, b)
        row = rows[profile]
        row["matched"] += 1
        row["unpaired_before"] -= 1
        row["unpaired_after"] -= 1
        row["changed"] += int(a != b)
        row["opposite"] += int({a, b} == {"true", "false"})
        row["unresolved"] += int(a not in ("true", "false") or b not in ("true", "false"))
    quality.exclude("unmatched", valid_left - shared_keys, valid_right - shared_keys)
    return list(rows.values())


def origins(grouped):
    by_id = defaultdict(set)
    for identifier, _, profile, valid in grouped:
        by_id[identifier].add(profile if valid else None)
    return by_id


def aware_timestamp(stamp):
    try:
        value = stamp if isinstance(stamp, datetime) else datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return None
    return value if value.tzinfo is not None else None


def evidence_time(report):
    """Order recorded RFC 3339 times without rounding to Python's microseconds."""
    meta = evaluation(report)
    stamp = meta.get("facts_at") if "facts_at" in meta or "facts_sha256" in meta else report.get("completed_at")
    if isinstance(stamp, datetime):
        stamp = stamp.isoformat()
    if not isinstance(stamp, str):
        return None
    match = re.fullmatch(
        r"(\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:)([0-5]\d|60)(?:\.(\d+))?"
        r"([Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)", stamp, re.ASCII,
    )
    if not match:
        return None
    head, seconds, fraction, zone = match.groups()
    leap = seconds == "60"
    whole = aware_timestamp(head.upper() + ("59" if leap else seconds) + zone.upper())
    if whole is None:
        return None
    if leap:
        try:
            utc = whole.astimezone(timezone.utc)
        except OverflowError:
            return None
        if (utc.hour, utc.minute) != (23, 59) or utc.day != monthrange(utc.year, utc.month)[1]:
            return None
    # Place a leap second after :59 but before the next minute. Fractional
    # digits compare lexically once equivalent trailing zeroes are removed.
    return whole, leap, (fraction or "").rstrip("0")


def compare(baseline, current):
    older, old_context = by_definition(baseline)
    newer, new_context = by_definition(current)
    complete = complete_results(baseline) and complete_results(current)
    same_host = compatible_hosts(baseline, current)
    first_time, second_time = evidence_time(baseline), evidence_time(current)
    reversed_dates = first_time is not None and second_time is not None and second_time < first_time
    changed_rules = not compatible_revisions(baseline, current)
    first_facts, second_facts = (digest(evaluation(report).get("facts_sha256")) for report in (baseline, current))
    # A targeted recheck can add evidence to the same original snapshot.
    same_snapshot = first_facts and first_facts == second_facts
    first_parts, second_parts = revisions(baseline), revisions(current)
    first_keys, second_keys = origins(older), origins(newer)
    rows = []
    for key in sorted(older.keys() | newer.keys()):
        identifier, instance, profile, valid = key
        unpaired_origin = not valid or any(identifier in index and profile not in index[identifier]
                                           for index in (first_keys, second_keys))
        left, right = first_parts.get(profile), second_parts.get(profile)
        incompatible = bool(profile and (not left or not right or left[0] != right[0]))
        same_result = profile and left and right and left[1] and left[1] == right[1]
        for before, after, reason in pairs(older.get(key, {}), newer.get(key, {}), origin_error=unpaired_origin):
            status = "inconclusive"
            if not reason:
                outcomes = tuple(row["result"] if isinstance(row.get("result"), str) else ""
                                 for row in (before, after))
                candidate = CONFIRMED.get(outcomes)
                if not complete:
                    reason = "incomplete"
                elif not same_host:
                    reason = "host"
                # Legacy standalone assessments can use opaque internal identifiers.
                elif (not identifier.strip() or (profile and not DEFINITION_ID.fullmatch(identifier))
                      or not POSITIVE.fullmatch(instance) or not POSITIVE.fullmatch(before["version"])):
                    reason = "invalid"
                elif (key, before["version"]) in old_context or (key, after["version"]) in new_context:
                    reason = "duplicate"
                elif incompatible:
                    reason = "catalogs"
                elif same_result and outcomes[0] != outcomes[1]:
                    reason = "conflict"
                elif not candidate:
                    reason = "result"
                elif candidate in ("introduced", "resolved") and reversed_dates:
                    reason = "chronology"
                elif changed_rules:
                    reason = "catalogs"
                elif candidate in ("introduced", "resolved") and same_snapshot:
                    reason = "same_snapshot"
                else:
                    status = candidate
            related = [item for item in (after, before) if item is not None]
            rows.append({
                **({"source_profile": profile} if profile else {}),
                "id": identifier, "instance": instance, "before": before, "after": after,
                "title": next((item["title"] for item in related
                               if isinstance(item.get("title"), str) and item["title"]), ""),
                "references": sorted({ref for item in related if isinstance(item.get("references"), list)
                                      for ref in item["references"] if isinstance(ref, str)}),
                "status": status, "reason": reason,
            })
    order = {status: index for index, status in enumerate(LABELS)}
    rows.sort(key=lambda row: order[row["status"]])
    return rows, Counter(row["status"] for row in rows)
