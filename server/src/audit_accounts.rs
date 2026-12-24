use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{auth::AuthError, snapshot_storage};

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn encrypt_with_key(
    password: &str,
    project: &str,
    account: &str,
    key: &[u8; 32],
) -> Result<Vec<u8>, AuthError> {
    let mut hmac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| AuthError::Unavailable)?;
    hmac.update(b"auditledger-audit-account-v1");
    let derived = Zeroizing::new(hmac.finalize().into_bytes().to_vec());
    let cipher = Aes256Gcm::new_from_slice(&derived[..]).map_err(|_| AuthError::Unavailable)?;
    let mut nonce = Zeroizing::new([0u8; 12]);
    getrandom::fill(nonce.as_mut()).map_err(|_| AuthError::Unavailable)?;
    let binding = format!("auditledger-audit-account-v1:{project}:{account}");
    let encrypted = cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&nonce[..]),
            Payload {
                msg: password.as_bytes(),
                aad: binding.as_bytes(),
            },
        )
        .map_err(|_| AuthError::Unavailable)?;
    let mut stored = nonce.to_vec();
    stored.extend(encrypted);
    Ok(stored)
}

pub(crate) fn save(
    database: &mut impl postgres::GenericClient,
    project: &str,
    account: Option<&str>,
    label: &str,
    username: &str,
    password: &str,
) -> Result<String, AuthError> {
    let valid_username = !username.is_empty()
        && username.len() <= 80
        && username
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && username.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b'\\' | b'-')
        });
    if label.is_empty()
        || label.chars().count() > 100
        || label
            .chars()
            .any(|character| character.is_control() || character == '\x7f')
        || !valid_username
    {
        return Err(invalid(
            "Укажите понятное название и корректный логин учётной записи.",
        ));
    }
    if (account.is_none() && password.is_empty())
        || password.len() > 256
        || password.contains(['\r', '\n', '\0'])
    {
        return Err(invalid("Введите пароль учётной записи в одну строку."));
    }
    let id = if let Some(account) = account {
        account.to_owned()
    } else {
        database
            .query_one("SELECT gen_random_uuid()::text", &[])?
            .get(0)
    };
    let encrypted = if password.is_empty() {
        None
    } else {
        let key = snapshot_storage::load_key(true)?.ok_or(AuthError::Unavailable)?;
        Some(encrypt_with_key(password, project, &id, &key)?)
    };
    if account.is_some() {
        if database.execute(
            "UPDATE audit_accounts SET label = $1, username = $2,
            encrypted_password = coalesce($3, encrypted_password), revision = gen_random_uuid()
            WHERE project_id = $4::text::uuid AND id = $5::text::uuid",
            &[&label, &username, &encrypted, &project, &id],
        )? == 0
        {
            return Err(invalid("Учётная запись не найдена."));
        }
    } else {
        let count: i64 = database
            .query_one(
                "SELECT count(*) FROM audit_accounts WHERE project_id = $1::text::uuid",
                &[&project],
            )?
            .get(0);
        if count >= 32 {
            return Err(invalid(
                "В проекте можно сохранить до 32 учётных записей аудита.",
            ));
        }
        database.execute("INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
            VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, gen_random_uuid())",
            &[&id, &project, &label, &username, &encrypted])?;
    }
    Ok(id)
}

fn decrypt_with_key(
    secret: &[u8],
    project: &str,
    account: &str,
    key: &[u8; 32],
) -> Result<Zeroizing<String>, AuthError> {
    if secret.len() < 28 {
        return Err(AuthError::InvalidInput(
            "Не удалось проверить учётные данные аудита.".into(),
        ));
    }
    let mut hmac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| AuthError::Unavailable)?;
    hmac.update(b"auditledger-audit-account-v1");
    let derived = Zeroizing::new(hmac.finalize().into_bytes().to_vec());
    let cipher = Aes256Gcm::new_from_slice(&derived[..]).map_err(|_| AuthError::Unavailable)?;
    let binding = format!("auditledger-audit-account-v1:{project}:{account}");
    let plain = cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&secret[..12]),
            Payload {
                msg: &secret[12..],
                aad: binding.as_bytes(),
            },
        )
        .map_err(|_| {
            AuthError::InvalidInput("Не удалось проверить учётные данные аудита.".into())
        })?;
    let password = String::from_utf8(plain).map_err(|_| {
        AuthError::InvalidInput("Не удалось проверить учётные данные аудита.".into())
    })?;
    if password.is_empty()
        || password
            .bytes()
            .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
    {
        return Err(AuthError::InvalidInput(
            "Не удалось проверить учётные данные аудита.".into(),
        ));
    }
    Ok(Zeroizing::new(password))
}

pub(crate) fn password(
    transaction: &mut postgres::Transaction<'_>,
    project: &str,
    account: &str,
    revision: &str,
) -> Result<Zeroizing<String>, AuthError> {
    let row = transaction
        .query_opt(
            "SELECT encrypted_password FROM audit_accounts
         WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND revision = $3::text::uuid",
            &[&project, &account, &revision],
        )?
        .ok_or_else(|| {
            AuthError::InvalidInput("Учётная запись изменилась. Запустите задание заново.".into())
        })?;
    let encrypted = row.get::<_, Vec<u8>>(0);
    let key = snapshot_storage::load_key(true)?.ok_or(AuthError::Unavailable)?;
    decrypt_with_key(&encrypted, project, account, &key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROJECT: &str = "11111111-1111-1111-1111-111111111111";
    const ACCOUNT: &str = "22222222-2222-2222-2222-222222222222";

    #[test]
    fn password_matches_python_and_binds_project_and_account() {
        let key: [u8; 32] = std::array::from_fn(|index| index as u8);
        let encrypted = hex(
            "000102030405060708090a0bd581cf689d1b1d272714f65ed1afe2d4d5b31ce683a9c355f27d37a8216236bdbd9584991d3d0b55554229d809",
        );
        assert_eq!(
            &*decrypt_with_key(&encrypted, PROJECT, ACCOUNT, &key).unwrap(),
            "Тестовый пароль"
        );
        assert!(
            decrypt_with_key(
                &encrypted,
                "33333333-3333-3333-3333-333333333333",
                ACCOUNT,
                &key
            )
            .is_err()
        );
        assert!(
            decrypt_with_key(
                &encrypted,
                PROJECT,
                "33333333-3333-3333-3333-333333333333",
                &key
            )
            .is_err()
        );
        let mut changed = encrypted.clone();
        changed[20] ^= 1;
        assert!(decrypt_with_key(&changed, PROJECT, ACCOUNT, &key).is_err());
        assert!(decrypt_with_key(&encrypted[..20], PROJECT, ACCOUNT, &key).is_err());
    }

    fn hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid fixture"),
                };
                digit(pair[0]) << 4 | digit(pair[1])
            })
            .collect()
    }
}
