"""Точное время готовых снимков Windows при импорте и сопоставлении."""

import re
from datetime import datetime, timezone


_STAMP = re.compile(
    r"(?P<date>[0-9]{4}(?:-[0-9]{2}-[0-9]{2}|[0-9]{4}))[Tt ]"
    r"(?P<time>[0-9]{2}(?::[0-9]{2}:[0-9]{2}|[0-9]{4}))"
    r"(?:[.,](?P<fraction>[0-9]+))?"
    r"(?P<zone>[Zz]|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])"
)


def instant_key(stamp):
    """Compare aware whole seconds, then decimal digits without trailing zeroes."""
    # Reject impossible offsets before datetime can normalize e.g. +03:75.
    parts = _STAMP.fullmatch(stamp) if isinstance(stamp, str) else None
    if not parts:
        return None
    try:
        whole = datetime.fromisoformat(f"{parts['date']}T{parts['time']}{parts['zone'].upper()}")
    except ValueError:
        return None
    # Older stored timestamps can be more precise than datetime or the current
    # interchange format. Never round them before checking chronology.
    return whole, (parts["fraction"] or "").rstrip("0")


def capture_time(stamp):
    """Canonicalize new input to the server's 0/3/6/9 digit precision."""
    instant = instant_key(stamp)
    if instant is None or len(instant[1]) > 9:
        raise ValueError("Invalid snapshot timestamp")
    whole, fraction = instant
    text = whole.isoformat(timespec="seconds")
    if not fraction:
        return text
    width = next(size for size in (3, 6, 9) if len(fraction) <= size)
    return text[:19] + "." + fraction.ljust(width, "0") + text[19:]


def storage_time(stamp):
    """Keep PostgreSQL from rounding the last three digits into another microsecond."""
    instant = instant_key(stamp)
    if instant is None or len(instant[1]) > 9:
        return stamp, 0
    whole, fraction = instant
    try:
        utc = whole.astimezone(timezone.utc)
    except OverflowError:
        return stamp, 0
    digits = fraction.ljust(9, "0")
    return f"{utc.isoformat(timespec='seconds')[:19]}.{digits[:6]}Z", int(digits[6:])


def facts_at_iso(captured, submicro_ns):
    """Display stored UTC observations with the same 0/3/6/9 digits as the native server."""
    if captured is None:
        return None
    utc = captured.astimezone(timezone.utc)
    seconds = utc.isoformat(timespec="seconds")[:19]
    if submicro_ns:
        return f"{seconds}.{utc.microsecond:06d}{submicro_ns:03d}Z"
    if utc.microsecond:
        fraction = f"{utc.microsecond:06d}"
        return f"{seconds}.{fraction[:3] if fraction.endswith('000') else fraction}Z"
    return seconds + "Z"


def in_window(instant, earliest, latest):
    return (instant is not None and earliest is not None and latest is not None
            and earliest <= instant <= latest)
