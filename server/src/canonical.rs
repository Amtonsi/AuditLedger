use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) fn encode(value: &Value) -> Vec<u8> {
    let mut text = String::new();
    append(value, &mut text);
    text.into_bytes()
}

/// Воспроизводит Python json.dumps с ensure_ascii=True, sort_keys=True и компактными разделителями.
pub(crate) fn digest(value: &Value) -> String {
    let mut text = String::new();
    append(value, &mut text);
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn append(value: &Value, output: &mut String) {
    match value {
        Value::Array(values) => {
            output.push('[');
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                append(item, output);
            }
            output.push(']');
        }
        Value::Object(values) => {
            output.push('{');
            let mut fields: Vec<_> = values.iter().collect();
            fields.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            for (index, (key, item)) in fields.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                append_string(key, output);
                output.push(':');
                append(item, output);
            }
            output.push('}');
        }
        Value::String(value) => append_string(value, output),
        other => write!(output, "{other}").expect("writing to String"),
    }
}

fn append_string(value: &str, output: &mut String) {
    output.push('"');
    for unit in value.encode_utf16() {
        match unit {
            0x22 => output.push_str("\\\""),
            0x5c => output.push_str("\\\\"),
            0x08 => output.push_str("\\b"),
            0x0c => output.push_str("\\f"),
            0x0a => output.push_str("\\n"),
            0x0d => output.push_str("\\r"),
            0x09 => output.push_str("\\t"),
            0x20..=0x7e => output.push(char::from_u32(u32::from(unit)).unwrap()),
            _ => write!(output, "\\u{unit:04x}").expect("writing to String"),
        }
    }
    output.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_python_canonical_order_and_utf16_escapes() {
        let mut output = String::new();
        append(
            &serde_json::json!({"ё": "🔒", "a": "Windows\n", "b": true}),
            &mut output,
        );
        assert_eq!(
            output,
            r#"{"a":"Windows\n","b":true,"\u0451":"\ud83d\udd12"}"#
        );
    }
}
