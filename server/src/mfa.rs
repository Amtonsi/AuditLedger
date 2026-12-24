use std::{
    env,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE};
use hmac::{Hmac, Mac};
use postgres::Transaction;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    accounts,
    auth::{self, AuthError},
    db::connect_from_environment,
    keys,
    sessions::Session,
};

pub(crate) const ADMINISTRATOR: &str = "(u.server_admin OR EXISTS (
    SELECT 1 FROM memberships m WHERE m.user_id = u.id AND m.role = 'administrator'
))";

pub(crate) const PENDING_SECONDS: i32 = 300;

pub(crate) enum Factor {
    Totp,
    Recovery,
}

fn required_with_lock(transaction: &mut Transaction<'_>, lock: &str) -> Result<bool, AuthError> {
    let stored = transaction
        .query_one(
            &format!("SELECT required FROM administrator_mfa_policy WHERE singleton {lock}"),
            &[],
        )?
        .get::<_, Option<bool>>(0);
    if let Some(required) = stored {
        return Ok(required);
    }
    match env::var("AUDIT_ADMIN_MFA_REQUIRED").as_deref() {
        Ok("1") => Ok(true),
        Ok("0") | Err(env::VarError::NotPresent) => Ok(false),
        _ => Err(AuthError::Unavailable),
    }
}

pub(crate) fn required(transaction: &mut Transaction<'_>) -> Result<bool, AuthError> {
    required_with_lock(transaction, "FOR SHARE")
}

pub(crate) fn required_for_update(transaction: &mut Transaction<'_>) -> Result<bool, AuthError> {
    required_with_lock(transaction, "FOR UPDATE")
}

pub(crate) fn write_policy(
    transaction: &mut Transaction<'_>,
    actor: &str,
    required: bool,
) -> Result<(), AuthError> {
    transaction.execute(
        "UPDATE administrator_mfa_policy SET required = $1 WHERE singleton",
        &[&required],
    )?;
    if required {
        let query = format!(
            "DELETE FROM sessions s USING users u
             WHERE s.user_id = u.id AND s.mfa_state = 'password'
               AND NOT u.must_change_password AND {ADMINISTRATOR}",
        );
        transaction.execute(&query, &[])?;
    }
    auth::record_event(
        transaction,
        Some(actor),
        if required {
            "mfa_policy_required"
        } else {
            "mfa_policy_optional"
        },
    )
}

pub(crate) fn verify(
    transaction: &mut Transaction<'_>,
    account: &str,
    code: &str,
) -> Result<Option<Factor>, AuthError> {
    verify_factor(transaction, account, code, false)
}

fn verify_factor(
    transaction: &mut Transaction<'_>,
    account: &str,
    code: &str,
    enrollment: bool,
) -> Result<Option<Factor>, AuthError> {
    let Some(factor) = transaction.query_opt(
        "SELECT secret, last_step, recovery_hashes FROM account_mfa
         WHERE user_id = $1::text::uuid AND (
            (NOT $2 AND activated_at IS NOT NULL)
            OR ($2 AND activated_at IS NULL AND pending_until > now())
         ) FOR UPDATE",
        &[&account, &enrollment],
    )?
    else {
        return Ok(None);
    };

    let ciphertext: Vec<u8> = factor.get(0);
    let key = load_key()?;
    let secret = open_secret(&key, account, &ciphertext)?;
    let code = code.trim();
    if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::Unavailable)?
            .as_secs();
        let step = i64::try_from(now / 30).map_err(|_| AuthError::Unavailable)?;
        if let Some(matched) = matching_step(&secret, code, step, factor.get(1)) {
            transaction.execute(
                "UPDATE account_mfa SET last_step = $1, activated_at = coalesce(activated_at, now())
                 WHERE user_id = $2::text::uuid",
                &[&matched, &account],
            )?;
            return Ok(Some(Factor::Totp));
        }
    } else if !enrollment && code.len() == 32 && code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let fingerprint = recovery_hash(code);
        let hashes: Vec<String> = factor.get(2);
        if hashes
            .iter()
            .any(|hash| bool::from(hash.as_bytes().ct_eq(fingerprint.as_bytes())))
        {
            transaction.execute(
                "UPDATE account_mfa SET recovery_hashes = array_remove(recovery_hashes, $1)
                 WHERE user_id = $2::text::uuid",
                &[&fingerprint, &account],
            )?;
            return Ok(Some(Factor::Recovery));
        }
    }
    Ok(None)
}

pub(crate) fn activate(session: &Session, address: &str, otp: &str) -> Result<bool, AuthError> {
    if session.mfa_state != "pending" {
        return Err(AuthError::Forbidden(
            "Для активации требуется отдельный сеанс настройки MFA.",
        ));
    }
    auth::rate_limit(&session.username, address, "enrollment:")?;
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let allowed = transaction
        .query_opt(
            "SELECT 1 FROM users WHERE id = $1::text::uuid AND disabled_at IS NULL
         AND NOT must_change_password FOR UPDATE",
            &[&session.id],
        )?
        .is_some();
    let activated = allowed && verify_factor(&mut transaction, &session.id, otp, true)?.is_some();
    if activated {
        transaction.execute(
            "DELETE FROM sessions WHERE user_id = $1::text::uuid",
            &[&session.id],
        )?;
    }
    auth::record_event(
        &mut transaction,
        Some(&session.id),
        if activated {
            "mfa_activated"
        } else {
            "mfa_failed"
        },
    )?;
    transaction.commit()?;
    Ok(activated)
}

pub(crate) fn disable(
    session: &Session,
    address: &str,
    password: &str,
    otp: &str,
) -> Result<(), AuthError> {
    if session.mfa_state != "verified" {
        return Err(AuthError::Forbidden(
            "Сначала подключите второй фактор и войдите с ним.",
        ));
    }
    auth::rate_limit(&session.username, address, "mfa-settings:")?;
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let required = required(&mut transaction)?;
    let query = format!(
        "SELECT u.password_hash, {ADMINISTRATOR} FROM users u
         WHERE id = $1::text::uuid AND disabled_at IS NULL AND NOT must_change_password FOR UPDATE"
    );
    let account = transaction
        .query_opt(&query, &[&session.id])?
        .ok_or(AuthError::Invalid)?;
    if required && account.get::<_, bool>(1) {
        return Err(AuthError::Forbidden(
            "Политика сервера требует MFA для администраторов.",
        ));
    }
    if password.chars().count() > 256 || !accounts::verify_password(password, Some(account.get(0)))?
    {
        return Err(AuthError::InvalidCurrentPassword);
    }
    if otp.len() != 6
        || !otp.bytes().all(|byte| byte.is_ascii_digit())
        || !matches!(
            verify(&mut transaction, &session.id, otp)?,
            Some(Factor::Totp)
        )
    {
        return Err(AuthError::InvalidInput(
            "Введите свежий шестизначный код из приложения-аутентификатора.".into(),
        ));
    }
    transaction.execute(
        "DELETE FROM account_mfa WHERE user_id = $1::text::uuid",
        &[&session.id],
    )?;
    transaction.execute(
        "DELETE FROM sessions WHERE user_id = $1::text::uuid",
        &[&session.id],
    )?;
    auth::record_event(&mut transaction, Some(&session.id), "mfa_disabled")?;
    transaction.commit()?;
    Ok(())
}

pub(crate) fn prepare(username: &str, output: &Path, replace: bool) -> Result<(), AuthError> {
    if !output.is_absolute() {
        return Err(AuthError::InvalidInput(
            "Укажите абсолютный путь к новому файлу в закрытом каталоге.".into(),
        ));
    }
    let key = load_key()?;
    let mut seed = Zeroizing::new([0u8; 20]);
    getrandom::fill(seed.as_mut()).map_err(|_| AuthError::FactorStorage)?;
    let mut codes = Zeroizing::new(Vec::with_capacity(8));
    for _ in 0..8 {
        let mut bytes = Zeroizing::new([0u8; 16]);
        getrandom::fill(bytes.as_mut()).map_err(|_| AuthError::FactorStorage)?;
        codes.push(data_encoding::HEXLOWER.encode(bytes.as_ref()));
    }
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let account = transaction
        .query_opt(
            "SELECT id::text FROM users WHERE username = $1 AND disabled_at IS NULL FOR UPDATE",
            &[&username],
        )?
        .ok_or_else(|| AuthError::InvalidInput("Активная учётная запись не найдена.".into()))?;
    let id: &str = account.get(0);
    let active = transaction
        .query_opt(
            "SELECT activated_at IS NOT NULL FROM account_mfa WHERE user_id = $1::text::uuid",
            &[&id],
        )?
        .is_some_and(|row| row.get::<_, bool>(0));
    if active && !replace {
        return Err(AuthError::InvalidInput(
            "MFA уже действует. Для подтверждённой замены используйте --replace.".into(),
        ));
    }
    let ciphertext = seal_secret(&key, id, seed.as_ref())?;
    let fingerprints: Vec<_> = codes.iter().map(|code| recovery_hash(code)).collect();
    transaction.execute(
        "INSERT INTO account_mfa(user_id, secret, pending_until, recovery_hashes)
         VALUES ($1::text::uuid, $2, now() + interval '30 minutes', $3)
         ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret,
         pending_until = excluded.pending_until, recovery_hashes = excluded.recovery_hashes,
         activated_at = NULL, last_step = -1",
        &[&id, &ciphertext, &fingerprints],
    )?;
    transaction.execute(
        "DELETE FROM sessions WHERE user_id = $1::text::uuid",
        &[&id],
    )?;
    auth::record_event(&mut transaction, Some(id), "mfa_prepared")?;
    let encoded = Zeroizing::new(data_encoding::BASE32.encode(seed.as_ref()));
    let joined_codes = Zeroizing::new(codes.join("\n"));
    let materials = Zeroizing::new(format!(
        "AuditLedger · {username}\nTOTP · SHA-1 · 6 digits · 30 seconds\nSecret: {}\nRecovery codes:\n{}\n",
        encoded.as_str(),
        joined_codes.as_str(),
    ));
    keys::write_new_secret(output, materials.as_bytes()).map_err(AuthError::InvalidInput)?;
    transaction.commit()?;
    Ok(())
}

pub(crate) type WebEnrollment = (Zeroizing<String>, String);

fn check_initial(
    transaction: &mut Transaction<'_>,
    user: &Session,
    password: &str,
) -> Result<(), AuthError> {
    if required_for_update(transaction)? || user.mfa_state != "password" {
        return Err(AuthError::Conflict(
            "Состояние MFA изменилось. Откройте настройки заново.",
        ));
    }
    let account = transaction
        .query_opt(
            "SELECT u.password_hash, EXISTS (SELECT 1 FROM account_mfa a WHERE a.user_id = u.id)
         FROM users u WHERE u.id = $1::text::uuid AND u.server_admin AND u.disabled_at IS NULL
           AND NOT u.must_change_password FOR UPDATE OF u",
            &[&user.id],
        )?
        .ok_or(AuthError::Forbidden(
            "Завершите настройку MFA своей учётной записи и войдите с кодом.",
        ))?;
    if account.get::<_, bool>(1) {
        return Err(AuthError::Forbidden(
            "Завершите настройку MFA своей учётной записи и войдите с кодом.",
        ));
    }
    if password.chars().count() > 256 || !accounts::verify_password(password, Some(account.get(0)))?
    {
        return Err(AuthError::InvalidCurrentPassword);
    }
    Ok(())
}

fn web_scope(user: &Session) -> Vec<u8> {
    format!(
        "auditledger-web-enrollment-v1:auditledger-totp-v1:{}{}",
        user.id, user.csrf
    )
    .into_bytes()
}

fn web_ticket(user: &Session, key: &[u8; 32]) -> Result<WebEnrollment, AuthError> {
    let mut secret = Zeroizing::new([0u8; 20]);
    let mut nonce = [0u8; 12];
    getrandom::fill(secret.as_mut()).map_err(|_| AuthError::FactorStorage)?;
    getrandom::fill(&mut nonce).map_err(|_| AuthError::FactorStorage)?;
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Unavailable)?
        .as_secs()
        + 600;
    let mut plaintext = Zeroizing::new(expires.to_be_bytes().to_vec());
    plaintext.extend_from_slice(secret.as_ref());
    let sealed = Aes256Gcm::new(key.into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &web_scope(user),
            },
        )
        .map_err(|_| AuthError::FactorStorage)?;
    let ticket = URL_SAFE.encode([nonce.as_slice(), sealed.as_slice()].concat());
    Ok((
        Zeroizing::new(data_encoding::BASE32.encode(secret.as_ref())),
        ticket,
    ))
}

fn web_secret(
    user: &Session,
    ticket: &str,
    key: &[u8; 32],
) -> Result<Option<Zeroizing<Vec<u8>>>, AuthError> {
    if ticket.len() != 76
        || !ticket.ends_with('=')
        || !ticket
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'='))
    {
        return Ok(None);
    }
    let raw = match URL_SAFE.decode(ticket) {
        Ok(raw) if raw.len() == 56 => raw,
        _ => return Ok(None),
    };
    let plaintext = match Aes256Gcm::new(key.into()).decrypt(
        Nonce::from_slice(&raw[..12]),
        Payload {
            msg: &raw[12..],
            aad: &web_scope(user),
        },
    ) {
        Ok(value) if value.len() == 28 => Zeroizing::new(value),
        _ => return Ok(None),
    };
    let expires = u64::from_be_bytes(
        plaintext[..8]
            .try_into()
            .map_err(|_| AuthError::FactorStorage)?,
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Unavailable)?
        .as_secs();
    Ok((expires > now).then(|| Zeroizing::new(plaintext[8..].to_vec())))
}

pub(crate) fn prepare_web(
    user: &Session,
    password: &str,
    address: &str,
) -> Result<WebEnrollment, AuthError> {
    auth::rate_limit(&user.username, address, "enrollment:")?;
    let key = load_key()?;
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    check_initial(&mut transaction, user, password)?;
    let enrollment = web_ticket(user, &key)?;
    transaction.commit()?;
    Ok(enrollment)
}

fn store_factor(
    transaction: &mut Transaction<'_>,
    user: &str,
    secret: &[u8],
    key: &[u8; 32],
    codes: &[String],
    step: Option<i64>,
) -> Result<(), AuthError> {
    let ciphertext = seal_secret(key, user, secret)?;
    let fingerprints: Vec<_> = codes.iter().map(|code| recovery_hash(code)).collect();
    let active = step.is_some();
    let step = step.unwrap_or(-1);
    transaction.execute(
        "INSERT INTO account_mfa(user_id, secret, pending_until, recovery_hashes, activated_at, last_step)
         VALUES ($1::text::uuid, $2, now() + interval '30 minutes', $3,
                 CASE WHEN $4 THEN now() ELSE NULL END, $5)
         ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret,
           pending_until = excluded.pending_until, recovery_hashes = excluded.recovery_hashes,
           activated_at = excluded.activated_at, last_step = excluded.last_step",
        &[&user, &ciphertext, &fingerprints, &active, &step],
    )?;
    Ok(())
}

pub(crate) fn confirm_web(
    user: &Session,
    password: &str,
    otp: &str,
    ticket: &str,
    address: &str,
) -> Result<Zeroizing<Vec<String>>, AuthError> {
    auth::rate_limit(&user.username, address, "enrollment:")?;
    let key = load_key()?;
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    check_initial(&mut transaction, user, password)?;
    let secret = web_secret(user, ticket, &key)?.ok_or(AuthError::Conflict(
        "Срок настройки истёк. Создайте новый ключ подключения.",
    ))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Unavailable)?
        .as_secs();
    let step = i64::try_from(now / 30).map_err(|_| AuthError::Unavailable)?;
    let matched = (otp.len() == 6 && otp.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| matching_step(secret.as_slice(), otp, step, -1))
        .flatten()
        .ok_or_else(|| {
            AuthError::InvalidInput("Код не подошёл. Введите текущий код из приложения.".into())
        })?;
    let minutes = crate::sessions::idle_minutes(&mut transaction)?;
    let updated = transaction.execute(
        "UPDATE sessions SET mfa_state = 'verified'
         WHERE user_id = $1::text::uuid AND csrf = $2 AND mfa_state = 'password' AND expires_at > now()
           AND last_seen_at > now() - make_interval(mins => $3)",
        &[&user.id, &user.csrf, &minutes],
    )?;
    if updated != 1 {
        return Err(AuthError::Invalid);
    }
    let mut codes = Zeroizing::new(Vec::with_capacity(8));
    for _ in 0..8 {
        let mut bytes = Zeroizing::new([0u8; 16]);
        getrandom::fill(bytes.as_mut()).map_err(|_| AuthError::FactorStorage)?;
        codes.push(data_encoding::HEXLOWER.encode(bytes.as_ref()));
    }
    store_factor(
        &mut transaction,
        &user.id,
        secret.as_slice(),
        &key,
        codes.as_slice(),
        Some(matched),
    )?;
    auth::record_event(&mut transaction, Some(&user.id), "mfa_activated")?;
    write_policy(&mut transaction, &user.id, true)?;
    transaction.commit()?;
    Ok(codes)
}

pub(crate) fn check_key(needed: bool) -> Result<(), AuthError> {
    if !needed && env::var_os("AUDIT_MFA_KEY_FILE").is_none() {
        return Ok(());
    }
    load_key().map(|_| ())
}

fn load_key() -> Result<Zeroizing<[u8; 32]>, AuthError> {
    let path = env::var_os("AUDIT_MFA_KEY_FILE")
        .map(PathBuf::from)
        .ok_or(AuthError::FactorStorage)?;
    if !path.is_absolute() {
        return Err(AuthError::FactorStorage);
    }
    let mut file = File::open(path).map_err(|_| AuthError::FactorStorage)?;
    let mut key = Zeroizing::new([0; 32]);
    file.read_exact(key.as_mut())
        .map_err(|_| AuthError::FactorStorage)?;
    if file.read(&mut [0]).map_err(|_| AuthError::FactorStorage)? != 0 {
        return Err(AuthError::FactorStorage);
    }
    Ok(key)
}

fn open_secret(
    key: &[u8; 32],
    account: &str,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    if data.len() < 12 + 16 {
        return Err(AuthError::FactorStorage);
    }
    let (nonce, ciphertext) = data.split_at(12);
    let aad = format!("auditledger-totp-v1:{account}");
    Aes256Gcm::new(key.into())
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| AuthError::FactorStorage)
}

fn seal_secret(key: &[u8; 32], account: &str, secret: &[u8]) -> Result<Vec<u8>, AuthError> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| AuthError::FactorStorage)?;
    let aad = format!("auditledger-totp-v1:{account}");
    let encrypted = Aes256Gcm::new(key.into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| AuthError::FactorStorage)?;
    Ok([nonce.as_slice(), &encrypted].concat())
}

fn matching_step(secret: &[u8], code: &str, current_step: i64, last_step: i64) -> Option<i64> {
    [current_step, current_step - 1].into_iter().find(|&step| {
        step > last_step
            && step >= 0
            && bool::from(totp(secret, step as u64).as_bytes().ct_eq(code.as_bytes()))
    })
}

fn totp(secret: &[u8], step: u64) -> String {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("valid HMAC key");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 15);
    let value = u32::from_be_bytes(digest[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", value % 1_000_000)
}

fn recovery_hash(code: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"auditledger-recovery-v1\0");
    hash.update(code.to_ascii_lowercase().as_bytes());
    format!("{:x}", hash.finalize())
}

#[cfg(test)]
pub(crate) fn test_factor(db: &mut postgres::Client, user: &str) -> Result<String, AuthError> {
    let key = load_key()?;
    let secret = b"12345678901234567890";
    let ciphertext = seal_secret(&key, user, secret)?;
    let code = "2a06b1c8d4b7436daf1b32290cb2b698";
    let fingerprints = [recovery_hash(code)];
    db.execute(
        "INSERT INTO account_mfa(user_id, secret, pending_until, activated_at, recovery_hashes)
         VALUES ($1::text::uuid, $2, now(), now(), $3)",
        &[&user, &ciphertext, &&fingerprints[..]],
    )?;
    Ok(code.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_totp_previous_step_but_rejects_reuse() {
        let secret = b"12345678901234567890";
        assert_eq!(totp(secret, 1), "287082");
        assert_eq!(matching_step(secret, "287082", 2, 0), Some(1));
        assert_eq!(matching_step(secret, "287082", 2, 1), None);
        assert_eq!(matching_step(secret, "287082", 3, 0), None);
    }
}
