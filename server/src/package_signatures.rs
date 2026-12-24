use std::{fs, path::Path};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{
    Signature, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::auth::AuthError;

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    algorithm: String,
    signer_sha256: String,
    signature: String,
}

pub(crate) fn verify(
    manifest: &[u8],
    metadata: Option<&[u8]>,
    trust_dir: Option<&Path>,
    required: bool,
) -> Result<Option<String>, AuthError> {
    let Some(metadata) = metadata else {
        if required {
            return Err(invalid("Требуется подпись Ed25519 пакета."));
        }
        return Ok(None);
    };
    let info: Metadata = serde_json::from_slice(metadata)
        .map_err(|_| invalid("Некорректные метаданные подписи Ed25519."))?;
    if info.algorithm != "Ed25519"
        || info.signer_sha256.len() != 64
        || !info
            .signer_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("Некорректные метаданные подписи Ed25519."));
    }
    let trust =
        trust_dir.ok_or_else(|| invalid("Для подписанного пакета не настроен каталог доверия."))?;
    let pem = fs::read_to_string(trust.join(format!("{}.pem", info.signer_sha256)))
        .map_err(|_| invalid("Ключ подписи не найден в каталоге доверия."))?;
    let key = VerifyingKey::from_public_key_pem(&pem)
        .map_err(|_| invalid("Доверенный ключ не является открытым ключом Ed25519."))?;
    if format!("{:x}", Sha256::digest(key.as_bytes())) != info.signer_sha256 {
        return Err(invalid(
            "Отпечаток ключа не соответствует настройкам доверия.",
        ));
    }
    let signature = STANDARD
        .decode(&info.signature)
        .map_err(|_| invalid("Подпись пакета не прошла проверку."))?;
    if signature.len() != 64 || STANDARD.encode(&signature) != info.signature {
        return Err(invalid("Подпись пакета не прошла проверку."));
    }
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&signature);
    key.verify_strict(manifest, &Signature::from_bytes(&bytes))
        .map_err(|_| invalid("Подпись пакета не прошла проверку."))?;
    Ok(Some(info.signer_sha256))
}

pub(crate) fn sign(manifest: &[u8], key_path: Option<&Path>) -> Result<Option<Vec<u8>>, AuthError> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::{Signer as _, SigningKey};

    let Some(path) = key_path else {
        return Ok(None);
    };
    let metadata =
        fs::symlink_metadata(path).map_err(|_| invalid("Файл ключа подписи пакета недоступен."))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
        || metadata.len() > 64 * 1024
    {
        return Err(invalid("Некорректный файл ключа подписи пакета."));
    }
    let pem = fs::read_to_string(path)
        .map_err(|_| invalid("Не удалось прочитать ключ подписи пакета."))?;
    let key = SigningKey::from_pkcs8_pem(&pem)
        .map_err(|_| invalid("Для подписи пакета требуется закрытый ключ Ed25519 PKCS#8."))?;
    let fingerprint = format!("{:x}", Sha256::digest(key.verifying_key().as_bytes()));
    let signature = STANDARD.encode(key.sign(manifest).to_bytes());
    Ok(Some(crate::canonical::encode(&serde_json::json!({
        "algorithm":"Ed25519","signer_sha256":fingerprint,"signature":signature,
    }))))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{
        Signer as _, SigningKey,
        pkcs8::{EncodePrivateKey as _, EncodePublicKey, spki::der::pem::LineEnding},
    };
    use sha2::Digest as _;

    #[test]
    fn verifies_python_ed25519_metadata_and_requires_configured_trust() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-package-signature-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let fingerprint = format!("{:x}", sha2::Sha256::digest(key.verifying_key().as_bytes()));
        std::fs::write(
            root.join(format!("{fingerprint}.pem")),
            key.verifying_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap(),
        )
        .unwrap();
        let manifest =
            crate::canonical::encode(&serde_json::json!({"source":"bdu","coverage":"selection"}));
        let metadata = crate::canonical::encode(
            &serde_json::json!({"algorithm":"Ed25519","signer_sha256":fingerprint,
            "signature":base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key.sign(&manifest).to_bytes())}),
        );
        assert_eq!(
            super::verify(&manifest, Some(&metadata), Some(&root), true)
                .unwrap()
                .as_deref(),
            Some(fingerprint.as_str())
        );
        let private = root.join("private.pem");
        std::fs::write(
            &private,
            key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let signed = super::sign(&manifest, Some(&private)).unwrap().unwrap();
        assert_eq!(
            super::verify(&manifest, Some(&signed), Some(&root), true)
                .unwrap()
                .as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(super::sign(&manifest, None).unwrap(), None);
        assert!(super::verify(b"changed", Some(&metadata), Some(&root), true).is_err());
        assert!(super::verify(&manifest, None, None, true).is_err());
        assert_eq!(super::verify(&manifest, None, None, false).unwrap(), None);
        assert!(super::verify(&manifest, Some(&metadata), None, false).is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
