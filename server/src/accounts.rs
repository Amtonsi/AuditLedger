use std::{
    fmt::Write as _,
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
};

use icu_casemap::CaseMapper;
use scrypt::{Params, scrypt};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{
    auth::{self, AuthError},
    db::connect_from_environment,
    sessions::Session,
};

const PASSWORD_LENGTH_ERROR: &str = "Введите пароль от 15 до 256 символов и повторите его.";
const PASSWORD_BLOCKED: &str = "Этот пароль легко подобрать. Выберите другую парольную фразу.";
const BLOCKLIST_INVALID: &str = "Серверный список запрещённых паролей недоступен или повреждён.";
const BLOCKLIST_LIMIT: usize = 8 * 1024 * 1024;
const COMMON_PASSWORDS: &[&str] = &[
    "123456789012345",
    "1234567890123456",
    "passwordpassword",
    "adminadminadmin",
    "administrator123",
    "qwertyuiopasdfgh",
    "qwerty1234567890",
];

pub(crate) fn add(username: &str) -> Result<(), String> {
    validate_username(username)?;
    let password = Zeroizing::new(
        rpassword::prompt_password("Password: ")
            .map_err(|_| "Could not read the password from the terminal")?,
    );
    let confirmation = Zeroizing::new(
        rpassword::prompt_password("Repeat password: ")
            .map_err(|_| "Could not read the password confirmation from the terminal")?,
    );
    let blocklist = blocklist_path();
    register(username, &password, &confirmation, blocklist.as_deref())
}

pub(crate) fn blocklist_path() -> Option<PathBuf> {
    std::env::var_os("AUDIT_PASSWORD_BLOCKLIST_FILE")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn change_password(
    user: &Session,
    address: &str,
    current: &str,
    new: &str,
    confirmation: &str,
) -> Result<(), AuthError> {
    validate_password(
        &user.username,
        new,
        confirmation,
        blocklist_path().as_deref(),
    )
    .map_err(|message| AuthError::InvalidInput(message.into()))?;
    if current.chars().count() > 256 {
        return Err(AuthError::InvalidCurrentPassword);
    }
    if current == new {
        return Err(AuthError::InvalidInput(
            "Новый пароль должен отличаться от текущего.".into(),
        ));
    }
    auth::rate_limit(&user.username, address, "password:")?;
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let account = transaction.query_opt(
        "SELECT password_hash, must_change_password, server_admin
         FROM users WHERE id = $1::text::uuid AND disabled_at IS NULL FOR UPDATE",
        &[&user.id],
    )?;
    let Some(account) = account else {
        return Err(AuthError::InvalidCurrentPassword);
    };
    if !verify_password(current, Some(account.get(0)))? {
        return Err(AuthError::InvalidCurrentPassword);
    }
    let hash = new_password_hash(new)?;
    transaction.execute(
        "UPDATE users SET password_hash = $1, must_change_password = false WHERE id = $2::text::uuid",
        &[&hash, &user.id],
    )?;
    transaction.execute(
        "DELETE FROM sessions WHERE user_id = $1::text::uuid",
        &[&user.id],
    )?;
    auth::record_event(&mut transaction, Some(&user.id), "password_changed")?;
    if std::env::var("AUDIT_INITIAL_CATALOG_REFRESH").as_deref() == Ok("1")
        && user.username == auth::BOOTSTRAP_USERNAME
        && current == auth::BOOTSTRAP_PASSWORD
        && account.get::<_, bool>(1)
        && account.get::<_, bool>(2)
    {
        for (kind, payload) in [
            ("bdu", "{}"),
            ("bda", "{}"),
            ("cve", "{}"),
            ("oval", "{\"fstec\":true}"),
        ] {
            transaction.execute(
                "INSERT INTO server_operations(kind, requested_by, payload)
                 VALUES ($1, $2::text::uuid, $3::text::jsonb) ON CONFLICT DO NOTHING",
                &[&kind, &user.id, &payload],
            )?;
        }
    }
    transaction.commit()?;
    Ok(())
}

pub(crate) fn register(
    username: &str,
    password: &str,
    confirmation: &str,
    blocklist: Option<&Path>,
) -> Result<(), String> {
    validate_username(username)?;
    validate_password(username, password, confirmation, blocklist)?;
    let hash = new_password_hash(password)?;
    let mut db = connect_from_environment()?;
    db.execute(
        "INSERT INTO users(username, password_hash) VALUES ($1, $2)",
        &[&username, &hash],
    )
    .map_err(|error| {
        if error.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION) {
            "Account already exists"
        } else {
            "Could not create account"
        }
    })?;
    Ok(())
}

pub(crate) fn validate_username(username: &str) -> Result<(), &'static str> {
    if (2..=64).contains(&username.len())
        && username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        Ok(())
    } else {
        Err("Username must be 2–64 ASCII letters, numbers, dots, underscores or dashes")
    }
}

pub(crate) fn validate_password(
    username: &str,
    password: &str,
    confirmation: &str,
    blocklist: Option<&Path>,
) -> Result<(), &'static str> {
    if !(15..=256).contains(&password.nfc().count())
        || password.chars().count() > 256
        || password != confirmation
    {
        return Err(PASSWORD_LENGTH_ERROR);
    }
    let candidate = password_key(password);
    let mut characters = candidate.chars();
    let first = characters.next();
    let mut blocked = COMMON_PASSWORDS.contains(&candidate.as_str())
        || candidate == password_key(username)
        || characters.all(|character| Some(character) == first);
    if let Some(blocklist) = blocklist {
        if !blocklist.is_absolute() {
            return Err(BLOCKLIST_INVALID);
        }
        let mut raw = Vec::new();
        File::open(blocklist)
            .and_then(|file| {
                file.take((BLOCKLIST_LIMIT + 1) as u64)
                    .read_to_end(&mut raw)
            })
            .map_err(|_| BLOCKLIST_INVALID)?;
        if raw.len() > BLOCKLIST_LIMIT {
            return Err(BLOCKLIST_INVALID);
        }
        let blocklist = std::str::from_utf8(&raw).map_err(|_| BLOCKLIST_INVALID)?;
        let blocklist = blocklist.strip_prefix('\u{feff}').unwrap_or(blocklist);
        blocked |= blocklist
            .split([
                '\n', '\r', '\u{000b}', '\u{000c}', '\u{001c}', '\u{001d}', '\u{001e}', '\u{0085}',
                '\u{2028}', '\u{2029}',
            ])
            .filter(|line| !line.is_empty())
            .any(|line| candidate == password_key(line));
    }
    if blocked {
        Err(PASSWORD_BLOCKED)
    } else {
        Ok(())
    }
}

fn password_key(value: &str) -> String {
    let normalized: String = value.nfc().collect();
    CaseMapper::new().fold_string(&normalized).into_owned()
}

pub(crate) fn new_password_hash(password: &str) -> Result<String, String> {
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).map_err(|_| "Could not generate a password salt")?;
    password_hash(password, &salt)
}

pub(crate) fn verify_password(password: &str, stored: Option<&str>) -> Result<bool, String> {
    let salt = stored
        .and_then(|hash| hash.split_once(':'))
        .and_then(|(salt, _)| {
            if salt.len() != 32 || !salt.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            let mut bytes = [0; 16];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&salt[index * 2..index * 2 + 2], 16).ok()?;
            }
            Some(bytes)
        });
    // Выполняем scrypt даже для неизвестного имени или повреждённого сохранённого хеша.
    let candidate = Zeroizing::new(password_hash(password, &salt.unwrap_or_default())?);
    Ok(stored.is_some_and(|hash| {
        salt.is_some() && bool::from(candidate.as_bytes().ct_eq(hash.as_bytes()))
    }))
}

fn password_hash(password: &str, salt: &[u8; 16]) -> Result<String, String> {
    // Сохраняем существующий формат базы данных и параметры scrypt из Python/OpenSSL.
    let params = Params::new(15, 8, 3, 64).map_err(|_| "Invalid scrypt parameters")?;
    let mut digest = Zeroizing::new([0u8; 64]);
    scrypt(password.as_bytes(), salt, &params, digest.as_mut())
        .map_err(|_| "Could not hash the password")?;
    let mut result = String::with_capacity(161);
    for byte in salt {
        write!(&mut result, "{byte:02x}").expect("writing to String");
    }
    result.push(':');
    for byte in digest.iter() {
        write!(&mut result, "{byte:02x}").expect("writing to String");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_the_same_scrypt_hash_as_the_original_server() {
        let salt = std::array::from_fn(|index| index as u8);
        assert_eq!(
            password_hash("тестовая фраза", &salt).unwrap(),
            concat!(
                "000102030405060708090a0b0c0d0e0f:",
                "a1d9819a4558eb88e5cc12a57aa1a46a8e30807ce692fa264331733bc5f1d4778",
                "663c3a711f17817c575cd7dc7eace7c4b46bd25ee985eefe015a09484090dfd",
            )
        );
    }

    #[test]
    fn checks_unicode_length_common_passwords_and_confirmation() {
        assert_eq!(password_key("STRAẞE"), password_key("strasse"));
        assert_eq!(
            validate_password("qa", "PasswordPassword", "PasswordPassword", None),
            Err(PASSWORD_BLOCKED)
        );
        assert_eq!(
            validate_password("qa", "расширенная фраза", "расширенная фраза", None),
            Ok(())
        );
        assert_eq!(
            validate_password("qa", "расширенная фраза", "расширенная Фраза", None),
            Err(PASSWORD_LENGTH_ERROR)
        );
    }
}
