"""Еженедельные локальные окна запуска для повторяющихся и ручных задач аудита."""

import re
from datetime import datetime

from .sources.base import CatalogError


WEEK = 7 * 1440
LINE = re.compile(r"([1-7])(?:-([1-7]))?\s+([0-2][0-9]):([0-5][0-9])-([0-2][0-9]):([0-5][0-9])")


def scheduled_start(db, value, timezone):
    if not value:
        return None
    try:
        local = datetime.strptime(value, "%Y-%m-%dT%H:%M")
    except ValueError as exc:
        raise CatalogError("Укажите дату и время первого запуска.") from exc
    row = db.execute("""
        WITH requested AS (SELECT %s::timestamp AS local_time, %s::text AS zone),
        scheduled AS (SELECT *, local_time AT TIME ZONE zone AS instant FROM requested)
        SELECT instant, instant > now() AS future, instant AT TIME ZONE zone AS local,
            EXISTS (
                SELECT 1
                FROM (VALUES (interval '-24 hours'), (interval '24 hours')) AS probes(shift_by)
                CROSS JOIN LATERAL (
                    SELECT ((local_time + shift_by) AT TIME ZONE zone) - shift_by AS candidate
                ) AS alternative
                WHERE candidate <> instant AND candidate AT TIME ZONE zone = local_time
            ) AS ambiguous
        FROM scheduled
    """, (local, timezone)).fetchone()
    if row["local"] != local:
        raise CatalogError("Такого местного времени нет из-за перевода часов.")
    if row["ambiguous"]:
        raise CatalogError("Это местное время наступает дважды из-за перевода часов. Выберите другое время или UTC.")
    if not row["future"]:
        raise CatalogError("Выберите дату и время в будущем.")
    return row["instant"]


def intervals(text):
    slots = []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) > 14:
        raise CatalogError("Укажите до 14 интервалов каждого типа.")
    for line in lines:
        match = LINE.fullmatch(line)
        if not match:
            raise CatalogError("Формат окна — 1-5 22:00-06:00. Дни 1–7 означают понедельник–воскресенье.")
        day, last_day, first_hour, first_minute, last_hour, last_minute = match.groups()
        start_day, end_day = int(day), int(last_day or day)
        start = int(first_hour) * 60 + int(first_minute)
        end = int(last_hour) * 60 + int(last_minute)
        if start_day > end_day or start >= 1440 or end > 1440 or start == end:
            raise CatalogError("Проверьте порядок дней и время. 24:00 допустимо только в конце окна.")
        for weekday in range(start_day - 1, end_day):
            left = weekday * 1440 + start
            right = weekday * 1440 + end + (1440 if end < start else 0)
            slots.append((left, min(right, WEEK)))
            if right > WEEK:
                slots.append((0, right - WEEK))
    return sorted(set(slots))


def policy(db, timezone, allow, deny):
    if not db.execute("SELECT 1 FROM pg_timezone_names WHERE name = %s", (timezone,)).fetchone():
        raise CatalogError("Укажите часовой пояс IANA, например Asia/Irkutsk или UTC.")
    allowed, blocked = intervals(allow), intervals(deny)
    candidates = set(range(WEEK)) if not allowed else {m for start, end in allowed for m in range(start, end)}
    candidates.difference_update(m for start, end in blocked for m in range(start, end))
    if not candidates:
        raise CatalogError("Запретные интервалы закрывают все возможные запуски.")
    return {"timezone": timezone, "allow": allowed, "deny": blocked, "allow_text": allow, "deny_text": deny}
