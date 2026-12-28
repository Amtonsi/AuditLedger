"""Aggregate the quality of saved answers, without storing a second copy of rows."""

from collections import Counter

from .oval import RESULT_LABELS

STATES = tuple(RESULT_LABELS)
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
        return {
            "matched": matched,
            "equal": equal,
            "changed": matched - equal,
            "boolean_equal": sum(pairs[key, key] for key in decisions),
            "opposite": opposite,
            "to_unknown": sum(pairs[key, "unknown"] for key in decisions),
            "to_not_evaluated": sum(pairs[key, "not evaluated"] for key in decisions),
            "same_unknown": pairs["unknown", "unknown"],
            "columns": list(STATES),
            "matrix": [{"state": a, "cells": [pairs[a, b] for b in STATES]} for a in STATES],
            "excluded": [
                {"code": key, "label": label, "before": self.before[key], "after": self.after[key]}
                for key, label in REASONS.items() if self.before[key] or self.after[key]
            ],
        }
