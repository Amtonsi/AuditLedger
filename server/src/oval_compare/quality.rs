//! Count saved answers only. The accumulator has no node, definition or evidence data.

use crate::oval::RESULTS;
use serde_json::{Value, json};

const N: usize = RESULTS.len();
const TIMING: [(&str, &str); 5] = [
    ("same_source", "Один и тот же исходный снимок"),
    ("reversed", "В позднем запуске данные старше"),
    ("same_time", "Время сбора совпадает"),
    ("undated", "Время сбора не подтверждено"),
    ("forward", "В позднем запуске данные новее"),
];
const REASONS: [(&str, &str); 9] = [
    ("incomplete", "Неполный отчёт"),
    ("missing", "Нет ответов с одной стороны"),
    ("context", "Различаются узлы или условия сравнения"),
    ("catalog", "Не подтверждена общая редакция каталога"),
    ("invalid", "Повторяющийся ключ или некорректная запись"),
    (
        "unmatched",
        "Нет однозначной пары с той же версией и экземпляром",
    ),
    ("class", "Различаются классы записей"),
    ("profile", "Не подтверждена общая редакция профиля"),
    (
        "conflict",
        "Одинаковая контрольная сумма при разных ответах",
    ),
];

#[derive(Default)]
pub(crate) struct AnswerQuality {
    pairs: [[usize; N]; N],
    excluded: [[usize; 2]; REASONS.len()],
    timing: [[u64; 2]; TIMING.len()],
}

fn state(value: &str) -> usize {
    RESULTS
        .iter()
        .position(|item| *item == value)
        .expect("validated OVAL answer")
}

impl AnswerQuality {
    pub(super) fn exclude(&mut self, reason: &'static str, before: usize, after: usize) {
        let i = REASONS
            .iter()
            .position(|(name, _)| *name == reason)
            .expect("known exclusion");
        self.excluded[i][0] += before;
        self.excluded[i][1] += after;
    }

    pub(super) fn record(&mut self, before: &str, after: &str) {
        self.pairs[state(before)][state(after)] += 1;
    }

    /// Compare original observations once per asset. Receipt time is not evidence
    /// of a new observation. Store counts only, never the identifiers or dates.
    pub(crate) fn record_timing(
        &mut self,
        shared: bool,
        earlier: Option<&str>,
        later: Option<&str>,
        rows: &[Value],
    ) {
        use crate::snapshot_storage::capture_instant;
        let sum = |name: &str| -> u64 { rows.iter().filter_map(|row| row[name].as_u64()).sum() };
        let matched = sum("matched");
        if matched == 0 {
            return;
        }
        let code = if shared {
            "same_source"
        } else {
            match (
                earlier.and_then(capture_instant),
                later.and_then(capture_instant),
            ) {
                (Some(a), Some(b)) if a < b => "forward",
                (Some(a), Some(b)) if a > b => "reversed",
                (Some(_), Some(_)) => "same_time",
                _ => "undated",
            }
        };
        let i = TIMING
            .iter()
            .position(|(name, _)| *name == code)
            .expect("known timing");
        self.timing[i][0] += matched;
        self.timing[i][1] += sum("changed");
    }

    pub(crate) fn summary(&self) -> Value {
        let matched: usize = self.pairs.iter().flatten().sum();
        let equal: usize = (0..N).map(|i| self.pairs[i][i]).sum();
        let n = |a, b| self.pairs[state(a)][state(b)];
        let matrix: Vec<_> = RESULTS
            .iter()
            .zip(self.pairs.iter())
            .map(|(key, cells)| json!({"state":key, "cells":cells}))
            .collect();
        let excluded: Vec<_> = REASONS
            .iter()
            .zip(self.excluded.iter())
            .filter(|(_, counts)| **counts != [0, 0])
            .map(|((code, label), counts)| {
                json!({
                    "code":code, "label":label, "before":counts[0], "after":counts[1]
                })
            })
            .collect();
        let timing: Vec<_> = TIMING
            .iter()
            .zip(self.timing.iter())
            .filter(|(_, counts)| counts[0] > 0)
            .map(|((code, label), counts)| {
                json!({
                    "code":code, "label":label, "matched":counts[0], "changed":counts[1]
                })
            })
            .collect();
        json!({
            "matched":matched, "equal":equal, "changed":matched-equal,
            "boolean_equal":n("true","true")+n("false","false"),
            "opposite":n("true","false")+n("false","true"),
            "to_unknown":n("true","unknown")+n("false","unknown"),
            "to_not_evaluated":n("true","not evaluated")+n("false","not evaluated"),
            "same_unknown":n("unknown","unknown"),
            "columns":RESULTS, "matrix":matrix, "excluded":excluded, "timing":timing,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archived_answer_counts_have_the_same_direction_as_the_reference() {
        // This fixture contains only aggregate counts, no asset or definition identifiers.
        let archive: Value = serde_json::from_str(include_str!(
            "../../../docs/acceptance/scanoval-matrix-qa33.json"
        ))
        .unwrap();
        assert_eq!(archive["same_state_proven"], false);
        let matrix = &archive["total"]["independent_snapshot"]["matrix"];
        let mut stats = AnswerQuality::default();
        for &a in RESULTS {
            for &b in RESULTS {
                for _ in 0..matrix[a][b].as_u64().unwrap() {
                    stats.record(a, b);
                }
            }
        }
        let q = stats.summary();
        assert_eq!(q["matched"], 96178);
        assert_eq!(q["equal"], 57557);
        assert_eq!(q["changed"], 38621);
        assert_eq!(q["boolean_equal"], 57529);
        assert_eq!(q["opposite"], 19);
        assert_eq!(q["to_unknown"], 38108);
        assert_eq!(q["to_not_evaluated"], 355);
        assert_eq!(q["same_unknown"], 28);
        assert_eq!(q["matrix"][state("true")]["cells"][state("unknown")], 71);
        assert_eq!(q["matrix"][state("unknown")]["cells"][state("false")], 139);
    }
}
