//! Сопоставляет опубликованные диапазоны сборок Windows со сборкой, полученной при сборе данных.

use std::collections::BTreeMap;
use std::ffi::{CString, c_char};
use std::panic::catch_unwind;
use std::{ptr, slice};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_INPUT: usize = 8 * 1024 * 1024;
type Version = [u64; 4];

#[derive(Deserialize)]
struct Input {
    installed: Version,
    groups: Vec<Vec<Value>>,
}

#[derive(Serialize)]
struct Range<'a> {
    from: &'a str,
    until: &'a str,
    inclusive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    exact: Option<bool>,
}

type Outcome<'a> = (&'a Value, u8, Range<'a>, bool);

fn version(text: &str) -> Option<Version> {
    let mut fields = [0; 4];
    let mut count = 0;
    for part in text.split('.') {
        if count == fields.len()
            || part.is_empty()
            || part.len() > 10
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        fields[count] = part.parse().ok()?;
        count += 1;
    }
    (count >= 2).then_some(fields)
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

fn match_range<'a>(row: &'a Value, installed: Version, unknown: &'a Value) -> Option<Outcome<'a>> {
    let record = row.as_object()?;
    let from = record.get("version")?.as_str()?;
    let lower = version(from)?;
    let base_status = record.get("status").unwrap_or(unknown);
    let until = record
        .get("lessThan")
        .filter(|value| truthy(value))
        .or(record.get("lessThanOrEqual"));
    let Some(until) = until.filter(|value| !value.is_null()) else {
        return (lower == installed).then_some((
            base_status,
            2,
            Range {
                from,
                until: from,
                inclusive: true,
                exact: Some(true),
            },
            false,
        ));
    };
    let until = until.as_str()?;
    let upper = version(until)?;
    let inclusive = record.contains_key("lessThanOrEqual");
    if installed[..3] != upper[..3]
        || installed < lower
        || installed > upper
        || installed == upper && !inclusive
    {
        return None;
    }

    let mut changes: BTreeMap<Version, (&str, &Value)> = BTreeMap::new();
    if let Some(transitions) = record.get("changes") {
        let invalid = || {
            (
                unknown,
                1,
                Range {
                    from,
                    until,
                    inclusive,
                    exact: None,
                },
                true,
            )
        };
        let Some(transitions) = transitions.as_array() else {
            return Some(invalid());
        };
        for transition in transitions {
            let Some(text) = transition.get("at").and_then(Value::as_str) else {
                return Some(invalid());
            };
            let status = transition.get("status").unwrap_or(unknown);
            let Some(at) = version(text)
                .filter(|at| lower <= *at && (*at < upper || inclusive && *at == upper))
            else {
                return Some(invalid());
            };
            if !matches!(status.as_str(), Some("affected" | "unaffected" | "unknown"))
                || changes
                    .get(&at)
                    .is_some_and(|(_, previous)| *previous != status)
            {
                return Some(invalid());
            }
            changes.insert(at, (text, status));
        }
    }
    changes.entry(lower).or_insert((from, base_status));
    let (&at, &(start, status)) = changes.range(..=installed).next_back()?;
    let later = changes
        .range((std::ops::Bound::Excluded(at), std::ops::Bound::Unbounded))
        .next();
    Some((
        status,
        1,
        Range {
            from: start,
            until: later.map_or(until, |(_, (text, _))| text),
            inclusive: inclusive && later.is_none(),
            exact: None,
        },
        record.get("changes").is_some_and(truthy),
    ))
}

fn encode_results(input: &Input) -> serde_json::Result<Vec<u8>> {
    let unknown = Value::String("unknown".into());
    let results: Vec<Vec<_>> = input
        .groups
        .iter()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| match_range(row, input.installed, &unknown))
                .collect()
        })
        .collect();
    serde_json::to_vec(&results)
}

/// Обрабатывает пакет JSON в UTF-8. Результат null означает, что вызывающая сторона должна выполнить резервную обработку.
///
/// # Безопасность
/// `data` должен быть доступен для чтения `len` байт на протяжении этого вызова.
/// Освободите ненулевой результат один раз с помощью `audit_windows_ranges_free_v1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn audit_windows_ranges_v1(data: *const u8, len: usize) -> *mut c_char {
    if data.is_null() || len > MAX_INPUT {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(data, len) };
        let input = serde_json::from_slice(bytes).ok()?;
        CString::new(encode_results(&input).ok()?)
            .ok()
            .map(CString::into_raw)
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// Освобождает результат, полученный из этой библиотеки.
///
/// # Безопасность
/// Указатель должен быть null или действительным, неизменённым результатом `audit_windows_ranges_v1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn audit_windows_ranges_free_v1(result: *mut c_char) {
    if !result.is_null() {
        drop(unsafe { CString::from_raw(result) });
    }
}
