use std::{
    io::{Read as _, Write as _},
    path::Path,
};

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, SecondsFormat, Utc};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{auth::AuthError, canonical};

const MARKER: &str = "_at_rest";
const SCHEME: &str = "aes-256-gcm-v1";
const ENCODING: &str = "zlib-v1";
const DEFAULT_JSONB_STRING_BYTES: usize = 192 * 1024 * 1024;
const KEY_SETTING: &str = "AUDIT_INVENTORY_ENCRYPTION_KEY_FILE";
const REQUIRED_SETTING: &str = "AUDIT_INVENTORY_ENCRYPTION_REQUIRED";

/// Use the same calendar, compact ISO forms and fractional precision at import
/// and at storage. Non-zero digits beyond nanoseconds are not interchangeable.
pub(crate) fn capture_instant(stamp: &str) -> Option<DateTime<chrono::FixedOffset>> {
    static FORMAT: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
        fancy_regex::Regex::new(concat!(
            r"\A([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{8})[Tt ]",
            r"([0-9]{2}:[0-9]{2}:[0-5][0-9]|[0-9]{4}[0-5][0-9])",
            r"(?:[.,]([0-9]{1,9})0*)?([Zz]|[+-][0-9]{2}:?[0-5][0-9])\z"
        ))
        .expect("static snapshot timestamp format")
    });
    let parts = FORMAT.captures(stamp).ok().flatten()?;
    let date = parts[1].replace('-', "");
    if date.starts_with("0000") {
        return None;
    }
    let time = parts[2].replace(':', "");
    let fraction = parts.get(3).map_or("0", |part| part.as_str());
    let offset = match &parts[4] {
        "Z" | "z" => "+0000",
        zone => zone,
    };
    DateTime::parse_from_str(
        &format!("{date}T{time}.{fraction}{offset}"),
        "%Y%m%dT%H%M%S%.f%z",
    )
    .ok()
}

/// Split the index key before PostgreSQL can round a fraction up to the
/// following microsecond. The report itself (including its digest) is untouched.
pub(crate) fn timestamp_parts(stamp: Option<&str>) -> (Option<String>, i16) {
    let Some(stamp) = stamp else {
        return (None, 0);
    };
    let Some(instant) = capture_instant(stamp) else {
        // Preserve the existing database conversion for legacy timestamp forms.
        return (Some(stamp.to_owned()), 0);
    };
    let instant = instant.with_timezone(&Utc);
    if !(1..=9999).contains(&chrono::Datelike::year(&instant)) {
        return (Some(stamp.to_owned()), 0);
    }
    (
        Some(instant.to_rfc3339_opts(SecondsFormat::Micros, true)),
        (instant.timestamp_subsec_nanos() % 1000) as i16,
    )
}

pub(crate) fn facts_at_iso(micros: Option<DateTime<Utc>>, submicro_ns: i16) -> Option<String> {
    let exact = micros? + chrono::Duration::nanoseconds(i64::from(submicro_ns));
    Some(exact.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

fn encryption_required() -> Result<bool, AuthError> {
    match std::env::var(REQUIRED_SETTING).as_deref() {
        Ok("1") => Ok(true),
        Ok("0") | Err(std::env::VarError::NotPresent) => Ok(false),
        _ => Err(AuthError::InvalidInput(format!(
            "Укажите 0 или 1 для {REQUIRED_SETTING}."
        ))),
    }
}

pub(crate) fn load_key(required: bool) -> Result<Option<Zeroizing<[u8; 32]>>, AuthError> {
    let required = encryption_required()? || required;
    let Some(name) = std::env::var_os(KEY_SETTING) else {
        return if required {
            Err(AuthError::InvalidInput(
                "Настройте серверный файл ключа шифрования снимков.".into(),
            ))
        } else {
            Ok(None)
        };
    };
    let path = Path::new(&name);
    if !path.is_absolute() {
        return Err(AuthError::InvalidInput(
            "Файл ключа шифрования снимков недоступен или неверен.".into(),
        ));
    }
    let bytes = std::fs::read(path).map_err(|_| {
        AuthError::InvalidInput("Файл ключа шифрования снимков недоступен или неверен.".into())
    })?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| {
        AuthError::InvalidInput("Файл ключа шифрования снимков недоступен или неверен.".into())
    })?;
    Ok(Some(Zeroizing::new(key)))
}

fn associated_data(project: &str, operation: &str, asset: &str, digest: &str) -> Vec<u8> {
    canonical::encode(&json!([SCHEME, project, operation, asset, digest]))
}

fn jsonb_string_bytes() -> Result<usize, AuthError> {
    #[cfg(test)]
    if let Some(value) = std::env::var_os("AUDIT_TEST_SNAPSHOT_JSONB_STRING_BYTES") {
        let value = value
            .to_str()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| (4..=DEFAULT_JSONB_STRING_BYTES).contains(value))
            .ok_or_else(|| AuthError::InvalidInput("Недопустимый тестовый лимит JSONB.".into()))?;
        return Ok(value);
    }
    Ok(DEFAULT_JSONB_STRING_BYTES)
}

fn invalid_snapshot() -> AuthError {
    AuthError::InvalidInput("Не удалось проверить или расшифровать снимок.".into())
}

fn seal_with_nonce(
    report: &Value,
    project: &str,
    operation: &str,
    asset: &str,
    digest: &str,
    key: &[u8; 32],
    nonce: [u8; 12],
) -> Result<Value, AuthError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| AuthError::Unavailable)?;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&canonical::encode(report))
        .map_err(|_| AuthError::Unavailable)?;
    let compressed = encoder.finish().map_err(|_| AuthError::Unavailable)?;
    let encrypted = cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&nonce),
            Payload {
                msg: &compressed,
                aad: &associated_data(project, operation, asset, digest),
            },
        )
        .map_err(|_| AuthError::Unavailable)?;
    let chunk_bytes = jsonb_string_bytes()? / 4 * 3;
    let data = encrypted
        .chunks(chunk_bytes)
        .map(|chunk| json!(STANDARD.encode(chunk)))
        .collect::<Vec<_>>();
    let mut envelope = json!({MARKER: SCHEME, "nonce": STANDARD.encode(nonce), "encoding": ENCODING, "data": data});
    if let Some(role) = report.get("role").and_then(Value::as_str) {
        envelope["role"] = json!(role);
    }
    Ok(envelope)
}

fn decompress_report(data: &[u8]) -> Result<Vec<u8>, AuthError> {
    let mut canonical = Vec::new();
    let mut decoder = ZlibDecoder::new(data);
    decoder
        .read_to_end(&mut canonical)
        .map_err(|_| invalid_snapshot())?;
    // A successful read can stop at the first stream and leave a suffix.
    // total_in discounts decoder read-ahead, unlike the reader's position.
    if decoder.total_in() != data.len() as u64 {
        return Err(invalid_snapshot());
    }
    Ok(canonical)
}

fn open_with_key(
    stored: &Value,
    project: &str,
    operation: &str,
    asset: &str,
    expected_digest: &str,
    key: Option<&[u8; 32]>,
) -> Result<Value, AuthError> {
    let report = if stored.get(MARKER).is_some() {
        if stored.get(MARKER).and_then(Value::as_str) != Some(SCHEME) {
            return Err(AuthError::InvalidInput(
                "Версия шифрования снимка не поддерживается.".into(),
            ));
        }
        let key = key.ok_or_else(|| {
            AuthError::InvalidInput("Настройте серверный файл ключа шифрования снимков.".into())
        })?;
        let decode = |name: &str| {
            stored
                .get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    AuthError::InvalidInput("Не удалось проверить или расшифровать снимок.".into())
                })
                .and_then(|value| {
                    STANDARD.decode(value).map_err(|_| {
                        AuthError::InvalidInput(
                            "Не удалось проверить или расшифровать снимок.".into(),
                        )
                    })
                })
        };
        let nonce = decode("nonce")?;
        if nonce.len() != 12 {
            return Err(AuthError::InvalidInput(
                "Не удалось проверить или расшифровать снимок.".into(),
            ));
        }
        let encoding = stored
            .get("encoding")
            .map(|value| value.as_str().ok_or_else(invalid_snapshot))
            .transpose()?;
        let data = match encoding {
            None => decode("data")?,
            Some(ENCODING) => {
                let chunks = stored
                    .get("data")
                    .and_then(Value::as_array)
                    .filter(|chunks| !chunks.is_empty())
                    .ok_or_else(invalid_snapshot)?;
                let mut data = Vec::new();
                for chunk in chunks {
                    let encoded = chunk
                        .as_str()
                        .filter(|text| !text.is_empty())
                        .ok_or_else(invalid_snapshot)?;
                    STANDARD
                        .decode_vec(encoded, &mut data)
                        .map_err(|_| invalid_snapshot())?;
                }
                data
            }
            _ => return Err(invalid_snapshot()),
        };
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| AuthError::Unavailable)?;
        let decrypted = cipher
            .decrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                Payload {
                    msg: &data,
                    aad: &associated_data(project, operation, asset, expected_digest),
                },
            )
            .map_err(|_| invalid_snapshot())?;
        drop(data);
        let canonical = if encoding == Some(ENCODING) {
            let uncompressed = decompress_report(&decrypted)?;
            drop(decrypted);
            uncompressed
        } else {
            decrypted
        };
        serde_json::from_slice::<crate::applicability::StrictJson>(&canonical)
            .map_err(|_| invalid_snapshot())?
            .0
    } else if key.is_some() {
        return Err(AuthError::InvalidInput(
            "Снимок требует переноса в зашифрованное хранилище.".into(),
        ));
    } else {
        stored.clone()
    };
    if !report.is_object() || canonical::digest(&report) != expected_digest {
        return Err(AuthError::InvalidInput(
            "Контрольная сумма сохранённого снимка не совпала.".into(),
        ));
    }
    Ok(report)
}

pub(crate) fn seal(
    report: &Value,
    project: &str,
    operation: &str,
    asset: &str,
    digest: &str,
) -> Result<Value, AuthError> {
    // A successful plain write must never produce something the reader
    // interprets as a storage envelope. The restriction is root-only.
    if !report.is_object() || report.get(MARKER).is_some() {
        return Err(AuthError::InvalidInput(
            "Ожидается объект снимка без служебного поля _at_rest в корне.".into(),
        ));
    }
    if let Some(key) = load_key(false)? {
        let mut nonce = Zeroizing::new([0u8; 12]);
        getrandom::fill(nonce.as_mut()).map_err(|_| AuthError::Unavailable)?;
        seal_with_nonce(report, project, operation, asset, digest, &key, *nonce)
    } else {
        Ok(report.clone())
    }
}

#[allow(dead_code)]
pub(crate) fn open(
    stored: &Value,
    project: &str,
    operation: &str,
    asset: &str,
    expected_digest: &str,
) -> Result<Value, AuthError> {
    let required = encryption_required()?;
    let key = load_key(required)?;
    open_with_key(
        stored,
        project,
        operation,
        asset,
        expected_digest,
        key.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compact_json_uses_one_complete_stream() {
        for length in [0, 32_768, 32_769, 200_000] {
            let input = canonical::encode(&json!({"label": "x".repeat(length)}));
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
            encoder.write_all(&input).unwrap();
            let data = encoder.finish().unwrap();
            assert_eq!(decompress_report(&data).unwrap(), input);
            assert!(
                decompress_report(&data[..data.len() - 1]).is_err(),
                "truncated"
            );
            assert!(
                decompress_report(&[&data[..], b"suffix"].concat()).is_err(),
                "trailing"
            );
            assert!(decompress_report(&data.repeat(2)).is_err(), "two streams");
        }
    }

    #[test]
    fn invalid_top_level_fields_fail_before_storage() {
        for report in [
            json!(null),
            json!([]),
            json!(false),
            json!({"_at_rest":null}),
            json!({"_at_rest":"sample"}),
        ] {
            assert!(matches!(
                seal(&report, "example", "job", "sample", "digest"),
                Err(AuthError::InvalidInput(_))
            ));
        }
    }

    #[test]
    fn compact_storage_example_for_both_readers() {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let mut restore = crate::test_env::EnvRestore::new();
        restore.set("AUDIT_TEST_SNAPSHOT_JSONB_STRING_BYTES", "32");
        let key = [21u8; 32];
        let nonce = [42u8; 12];
        let report = json!({
            "label":"Пример 📦",
            "items":[false, 0, null, "", {"_at_rest":"nested"}]
        });
        let digest = canonical::digest(&report);
        let stored =
            seal_with_nonce(&report, "example", "job", "sample", &digest, &key, nonce).unwrap();
        assert!(stored["data"].as_array().unwrap().len() > 1);
        assert_eq!(
            open_with_key(&stored, "example", "job", "sample", &digest, Some(&key)).unwrap(),
            report
        );
        // Pin one existing file without depending on a particular compressor's byte output.
        let example: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/stored_compact_example.json"
        ))
        .unwrap();
        assert_eq!(
            open_with_key(&example, "example", "job", "sample", &digest, Some(&key)).unwrap(),
            report
        );
        let mut extra = example;
        extra["data"].as_array_mut().unwrap().insert(0, json!(""));
        assert!(open_with_key(&extra, "example", "job", "sample", &digest, Some(&key)).is_err());
    }

    #[test]
    fn compact_numeric_example_agrees_with_both_readers() {
        let report = json!({
            "label": "Пример \u{7f}",
            "numbers": [5.960464477539062e-7, 1.0e-5, 1.0e-6, 1.0e16, -0.0, u64::MAX]
        });
        let canonical = canonical::encode(&report);
        let digest = canonical::digest(&report);
        let key = [53u8; 32];
        let stored = seal_with_nonce(
            &report, "example", "job", "sample", &digest, &key, [52u8; 12],
        )
        .unwrap();
        let example: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/stored_compact_numbers.json"
        ))
        .unwrap();
        assert_eq!(canonical, example["canonical"].as_str().unwrap().as_bytes());
        assert_eq!(
            open_with_key(
                &example["stored"],
                "example",
                "job",
                "sample",
                &digest,
                Some(&key)
            )
            .unwrap(),
            report
        );
        assert_eq!(
            open_with_key(&stored, "example", "job", "sample", &digest, Some(&key)).unwrap(),
            report
        );
    }

    #[test]
    fn legacy_representation_has_no_encoding_field() {
        let key = [26u8; 32];
        let report = json!({"example": "plain"});
        let digest = canonical::digest(&report);
        let mut old =
            legacy_seal_with_nonce(&report, "sample", "job", "entry", &digest, &key, [19u8; 12]);
        for unsupported in [json!(null), json!(false), json!(0), json!("other")] {
            old["encoding"] = unsupported;
            assert!(open_with_key(&old, "sample", "job", "entry", &digest, Some(&key)).is_err());
        }
    }

    #[test]
    fn timestamp_parts_preserve_exact_instant_across_second_boundaries() {
        assert_eq!(timestamp_parts(None), (None, 0));
        assert_eq!(facts_at_iso(None, 0), None);
        assert_eq!(timestamp_parts(Some("legacy")), (Some("legacy".into()), 0));
        for (stamp, utc, tail) in [
            (
                "20260101t230000,123456789-1100",
                "2026-01-02T10:00:00.123456789Z",
                789,
            ),
            (
                "2026-01-02T08:00:00.0000001+08:00",
                "2026-01-02T00:00:00.000000100Z",
                100,
            ),
            (
                "2026-01-01T20:59:59.999999999-03:00",
                "2026-01-01T23:59:59.999999999Z",
                999,
            ),
            ("2026-01-02T00:00:00Z", "2026-01-02T00:00:00Z", 0),
            (
                "1969-12-31T23:59:59.9999995Z",
                "1969-12-31T23:59:59.999999500Z",
                500,
            ),
        ] {
            let (sql, remainder) = timestamp_parts(Some(stamp));
            assert_eq!(remainder, tail);
            let base: DateTime<Utc> = sql.unwrap().parse().unwrap();
            assert_eq!(base.timestamp_subsec_nanos() % 1000, 0);
            assert_eq!(facts_at_iso(Some(base), remainder).as_deref(), Some(utc));
        }
        for tail in 0..=999 {
            let stamp = format!("2026-01-01T00:00:00.999999{tail:03}Z");
            let (sql, ns) = timestamp_parts(Some(&stamp));
            assert_eq!(sql.as_deref(), Some("2026-01-01T00:00:00.999999Z"));
            assert_eq!(ns, tail);
        }
    }

    fn legacy_seal_with_nonce(
        report: &Value,
        project: &str,
        operation: &str,
        asset: &str,
        digest: &str,
        key: &[u8; 32],
        nonce: [u8; 12],
    ) -> Value {
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let encrypted = cipher
            .encrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                Payload {
                    msg: &canonical::encode(report),
                    aad: &associated_data(project, operation, asset, digest),
                },
            )
            .unwrap();
        let mut envelope = json!({MARKER: SCHEME, "nonce": STANDARD.encode(nonce), "data": STANDARD.encode(encrypted)});
        if let Some(role) = report.get("role").and_then(Value::as_str) {
            envelope["role"] = json!(role);
        }
        envelope
    }

    #[test]
    fn compact_envelope_chunks_every_jsonb_string_below_configured_limit() {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let mut restore = crate::test_env::EnvRestore::new();
        restore.set("AUDIT_TEST_SNAPSHOT_JSONB_STRING_BYTES", "128");
        assert!(DEFAULT_JSONB_STRING_BYTES <= 268_435_455);
        let key = [11u8; 32];
        let nonce = [12u8; 12];
        let entropy = (0..3072)
            .map(|index| ((index * 197 + index / 251 * 29) % 256) as u8)
            .collect::<Vec<_>>();
        let report = json!({"host":"vm01", "facts": STANDARD.encode(entropy)});
        let digest = canonical::digest(&report);
        let stored = seal_with_nonce(
            &report,
            "project",
            "operation",
            "192.168.152.10",
            &digest,
            &key,
            nonce,
        )
        .unwrap();
        let chunks = stored["data"].as_array().unwrap();
        assert!(chunks.len() > 1);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.as_str().unwrap().len() <= 128)
        );
        assert_eq!(
            open_with_key(
                &stored,
                "project",
                "operation",
                "192.168.152.10",
                &digest,
                Some(&key),
            )
            .unwrap(),
            report
        );
    }

    #[test]
    fn compact_envelope_losslessly_roundtrips_all_fact_families() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let repeated = "repeatable-evidence-".repeat(128);
        let report = json!({
            "host": "vm01",
            "role": "workstation",
            "windows_oval": {"definitions": [{"id": "oval:1", "evidence": repeated}]},
            "software": [{"kind": "msi", "name": "Suite", "evidence": repeated}],
            "file_walk": {"files": [{"path": r"C:\data\file.bin", "sha256": repeated}]},
            "audit": {"sections": {"accounts": {"events": [{"detail": repeated}]}}}
        });
        let original = canonical::encode(&report);
        let digest = canonical::digest(&report);
        let stored = seal_with_nonce(
            &report,
            "project",
            "operation",
            "192.168.152.10",
            &digest,
            &key,
            nonce,
        )
        .unwrap();
        assert_eq!(stored["_at_rest"], SCHEME);
        assert_eq!(stored["encoding"], "zlib-v1");
        assert!(stored["data"].is_array());
        let legacy = legacy_seal_with_nonce(
            &report,
            "project",
            "operation",
            "192.168.152.10",
            &digest,
            &key,
            nonce,
        );
        let compact_size = serde_json::to_vec(&stored).unwrap().len();
        let legacy_size = serde_json::to_vec(&legacy).unwrap().len();
        eprintln!(
            "compact envelope: canonical={} bytes, legacy={} bytes, compact={} bytes",
            original.len(),
            legacy_size,
            compact_size
        );
        assert!(compact_size < legacy_size);
        let opened = open_with_key(
            &stored,
            "project",
            "operation",
            "192.168.152.10",
            &digest,
            Some(&key),
        )
        .unwrap();
        assert_eq!(canonical::encode(&opened), original);
        assert_eq!(opened, report);
        assert_eq!(canonical::digest(&opened), digest);
        for (other_project, other_digest) in [("other", digest.as_str()), ("project", "other")] {
            assert!(
                open_with_key(
                    &stored,
                    other_project,
                    "operation",
                    "192.168.152.10",
                    other_digest,
                    Some(&key),
                )
                .is_err()
            );
        }
        let mut tampered = stored.clone();
        tampered["data"][0] = json!("AA==");
        assert!(
            open_with_key(
                &tampered,
                "project",
                "operation",
                "192.168.152.10",
                &digest,
                Some(&key),
            )
            .is_err()
        );
    }

    #[test]
    fn sealed_snapshots_match_python_and_verify_associated_data() {
        let key = [
            0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let nonce = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let report = json!({"host": "vm01", "role": "workstation"});
        let digest = "7d60797f689b53bd5fb721aeabe3c3f104db71151f9170cb6a3628ecb7b11251";
        let stored = legacy_seal_with_nonce(
            &report,
            "project",
            "operation",
            "192.168.152.10",
            digest,
            &key,
            nonce,
        );
        assert_eq!(stored["_at_rest"], "aes-256-gcm-v1");
        assert_eq!(stored["role"], "workstation");
        assert_eq!(
            stored["data"],
            "PCC+dLaR4CGvN/q7gMtUT/G561HSQX0LVxWO9mkIdNtufoyBB70OhCwg0vM77Way/72v5w=="
        );
        let opened = open_with_key(
            &stored,
            "project",
            "operation",
            "192.168.152.10",
            digest,
            Some(&key),
        )
        .unwrap();
        assert_eq!(opened, report);
        assert!(
            open_with_key(
                &stored,
                "other",
                "operation",
                "192.168.152.10",
                digest,
                Some(&key)
            )
            .is_err()
        );
        assert!(
            open_with_key(
                &stored,
                "project",
                "operation",
                "192.168.152.10",
                "other",
                Some(&key)
            )
            .is_err()
        );
        assert!(
            open_with_key(
                &report,
                "project",
                "operation",
                "192.168.152.10",
                digest,
                Some(&key)
            )
            .is_err()
        );
        let mut short_nonce = stored.clone();
        short_nonce["nonce"] = json!("AA==");
        assert!(
            open_with_key(
                &short_nonce,
                "project",
                "operation",
                "192.168.152.10",
                digest,
                Some(&key)
            )
            .is_err()
        );
    }
}
