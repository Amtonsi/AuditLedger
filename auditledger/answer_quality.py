"""Aggregate the quality of saved answers, without storing a second copy of rows."""

from collections import Counter

from .oval import RESULT_LABELS
from .snapshot_time import instant_key

STATES = tuple(RESULT_LABELS)
TIMING = {
    "same_source": "Один и тот же исходный снимок",
    "reversed": "В позднем запуске данные старше",
    "same_time": "Время сбора совпадает",
    "undated": "Время сбора не подтверждено",
    "forward": "В позднем запуске данные новее",
}
REASONS = {
    "incomplete": "Неполный отчёт",
    "missing": "Нет ответов с одной стороны",
    "context": "Различаются узлы или условия сравнения",
    "catalog": "Не подтверждена общая редакция каталога",
    "invalid": "Повторяющийся ключ или некорректная запись",
    "unmatched": "Нет однозначной пары с той же версией и экземпляром",
    "class": "Различаются классы записей",
    "profile": "Не подтверждена общая редакция профиля",
    "conflict": "Одинаковая контрольная сумма при разных ответах",
}


class AnswerQuality:
    """Fixed-size transition table and disjoint counts of rows excluded on each side."""

    def __init__(self):
        self.pairs = Counter()
        self.before = Counter()
        self.after = Counter()
        self.timing = Counter()
        self.changed = Counter()

    def record_timing(self, shared, earlier, later, rows):
        """Count pairs by source, without retaining timestamps or source ids."""
        count = sum(row["matched"] for row in rows)
        if not count:
            return
        if shared:
            key = "same_source"
        else:
            a, b = instant_key(earlier), instant_key(later)
            if not a or not b or len(a[1]) > 9 or len(b[1]) > 9:
                key = "undated"
            elif a == b:
                key = "same_time"
            else:
                key = "forward" if a < b else "reversed"
        self.timing[key] += count
        self.changed[key] += sum(row["changed"] for row in rows)

    def exclude(self, reason, before, after):
        if reason not in REASONS or any(type(n) is not int or n < 0 for n in (before, after)):
            raise ValueError("Invalid exclusion counts or reason")
        self.before[reason] += before
        self.after[reason] += after

    def record(self, before, after):
        if before not in STATES or after not in STATES:
            raise ValueError("Invalid saved answer")
        self.pairs[before, after] += 1

    def summary(self):
        pairs = self.pairs
        matched = sum(pairs.values())
        decisions = ("true", "false")
        equal = sum(pairs[key, key] for key in STATES)
        opposite = pairs["true", "false"] + pairs["false", "true"]
        # Keep the directions separate. A new true in a different pair must not
        # cancel a true that became false or unknown.
        kept = pairs["true", "true"]
        destinations = [{"state": key, "count": pairs["true", key]}
                        for key in STATES if key != "true" and pairs["true", key]]
        changed = sum(row["count"] for row in destinations)
        gained = sum(pairs[key, "true"] for key in STATES if key != "true")
        return {
            "matched": matched,
            "equal": equal,
            "changed": matched - equal,
            "boolean_equal": sum(pairs[key, key] for key in decisions),
            "opposite": opposite,
            "to_unknown": sum(pairs[key, "unknown"] for key in decisions),
            "unknown_after_true": pairs["true", "unknown"],
            "unknown_after_false": pairs["false", "unknown"],
            "true_answers": {
                "before": kept + changed, "after": kept + gained, "kept": kept,
                "changed": changed, "gained": gained, "destinations": destinations,
            },
            "to_not_evaluated": sum(pairs[key, "not evaluated"] for key in decisions),
            "same_unknown": pairs["unknown", "unknown"],
            "columns": list(STATES),
            "matrix": [{"state": a, "cells": [pairs[a, b] for b in STATES]} for a in STATES],
            "timing": [
                {"code": key, "label": label, "matched": self.timing[key], "changed": self.changed[key]}
                for key, label in TIMING.items() if self.timing[key]
            ],
            "excluded": [
                {"code": key, "label": label, "before": self.before[key], "after": self.after[key]}
                for key, label in REASONS.items() if self.before[key] or self.after[key]
            ],
        }
