use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use postgres::Transaction;
use sha2::{Digest, Sha256};

use crate::{accounts, db::connect_from_environment, mfa, projects};

pub(crate) const SESSION_SECONDS: i32 = 8 * 60 * 60;
pub(crate) const BOOTSTRAP_USERNAME: &str = "Admin";
pub(crate) const BOOTSTRAP_PASSWORD: &str = "Admin";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuthError {
    Invalid,
    InvalidCurrentPassword,
    Limited,
    QueueFull,
    Forbidden(&'static str),
    Conflict(&'static str),
    ConflictOwned(String),
    InvalidInput(String),
    NotFound(&'static str),
    FactorStorage,
    CatalogReadTimeout,
    ExportUnavailable(&'static str),
    Unavailable,
}

impl From<postgres::Error> for AuthError {
    fn from(error: postgres::Error) -> Self {
        eprintln!("Database error: {error:?}");
        Self::Unavailable
    }
}

impl From<String> for AuthError {
    fn from(_: String) -> Self {
        Self::Unavailable
    }
}

pub(crate) struct Login {
    pub token: String,
    pub location: &'static str,
}

pub(crate) fn login(
    username: &str,
    password: &str,
    address: &str,
    allow_setup: bool,
    secure: bool,
    otp: &str,
) -> Result<Login, AuthError> {
    if username.chars().count() > 64
        || password.chars().count() > 256
        || username.contains('\0')
        || otp.chars().count() > 32
    {
        return Err(AuthError::Invalid);
    }
    let mut db = connect_from_environment()?;
    // Charge the attempt in its own transaction, before the password check.
    rate_limit_with(&mut db, username, address, "")?;
    let mut lookup = db.transaction()?;
    let mut user = lookup.query_opt(
        "SELECT id::text, password_hash, disabled_at IS NOT NULL FROM users WHERE username = $1",
        &[&username],
    )?;
    if user.is_none()
        && allow_setup
        && username == BOOTSTRAP_USERNAME
        && password == BOOTSTRAP_PASSWORD
    {
        lookup.batch_execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")?;
        if lookup
            .query_opt("SELECT 1 FROM users LIMIT 1", &[])?
            .is_none()
        {
            let password_hash = accounts::new_password_hash(password)?;
            let created = lookup.query_one(
                "INSERT INTO users(username, password_hash, must_change_password, server_admin)
                 VALUES ($1, $2, true, true) RETURNING id::text, password_hash, false",
                &[&username, &password_hash],
            )?;
            projects::create(&mut lookup, "Аудит инфраструктуры", created.get(0), false)?;
            user = Some(created);
        }
    }
    lookup.commit()?;

    let account = user.as_ref().map(|user| user.get::<_, &str>(0));
    let previous_hash = user.as_ref().map(|user| user.get::<_, &str>(1));
    let valid = accounts::verify_password(password, previous_hash)?;
    let mut transaction = db.transaction()?;
    let mut location = "/welcome";
    let mut state = "password";
    let mut authenticated = false;
    if let Some(user) = user.as_ref().filter(|row| valid && !row.get::<_, bool>(2)) {
        let require_mfa = mfa::required(&mut transaction)?;
        let query = format!(
            "SELECT u.must_change_password, {administrator}, a.user_id IS NOT NULL, a.activated_at IS NOT NULL
             FROM users u LEFT JOIN account_mfa a ON a.user_id = u.id
             WHERE u.id = $1::text::uuid AND u.disabled_at IS NULL AND u.password_hash = $2
               AND (NOT u.must_change_password OR $3) FOR UPDATE OF u",
            administrator = mfa::ADMINISTRATOR,
        );
        let id: &str = user.get(0);
        let previous_hash: &str = user.get(1);
        let permit_initial_account = allow_setup || (secure && password != BOOTSTRAP_PASSWORD);
        if let Some(current) =
            transaction.query_opt(&query, &[&id, &previous_hash, &permit_initial_account])?
        {
            authenticated = true;
            if current.get::<_, bool>(0) {
                location = "/account";
            } else if current.get::<_, bool>(3) {
                match mfa::verify(&mut transaction, id, otp)? {
                    Some(mfa::Factor::Totp) => state = "verified",
                    Some(mfa::Factor::Recovery) => {
                        state = "verified";
                        record_event(&mut transaction, Some(id), "mfa_recovery")?;
                    }
                    None => {
                        authenticated = false;
                        record_event(&mut transaction, Some(id), "mfa_failed")?;
                    }
                }
            } else if current.get::<_, bool>(2) || (require_mfa && current.get::<_, bool>(1)) {
                location = "/account/mfa";
                state = "pending";
            }
        }
    }
    if !authenticated {
        record_event(&mut transaction, account, "login_failed")?;
        transaction.commit()?;
        return Err(AuthError::Invalid);
    }
    let token = generate_token()?;
    let csrf = generate_token()?;
    let seconds = if state == "pending" {
        mfa::PENDING_SECONDS
    } else {
        SESSION_SECONDS
    };
    transaction.execute(
        "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
         VALUES ($1, $2::text::uuid, $3, now() + make_interval(secs => $4::integer), $5)",
        &[&token_hash(&token), &account, &csrf, &seconds, &state],
    )?;
    record_event(&mut transaction, account, "login")?;
    transaction.commit()?;
    Ok(Login { token, location })
}

pub(crate) fn rate_limit(username: &str, address: &str, purpose: &str) -> Result<(), AuthError> {
    rate_limit_with(&mut connect_from_environment()?, username, address, purpose)
}

fn rate_limit_with(
    db: &mut postgres::Client,
    username: &str,
    address: &str,
    purpose: &str,
) -> Result<(), AuthError> {
    let mut transaction = db.transaction()?;
    let name = icu_casemap::CaseMapper::new().fold_string(username);
    let mut limited = false;
    for key in [
        format!("{purpose}ip:{address}"),
        format!("{purpose}user:{name}"),
    ] {
        let attempts: i32 = transaction
            .query_one(
                "INSERT INTO login_limits VALUES ($1, now(), 1)
             ON CONFLICT (fingerprint) DO UPDATE SET
               attempts = CASE WHEN login_limits.window_start < now() - interval '5 minutes'
                          THEN 1 ELSE LEAST(login_limits.attempts + 1, 16) END,
               window_start = CASE WHEN login_limits.window_start < now() - interval '5 minutes'
                          THEN now() ELSE login_limits.window_start END
             RETURNING attempts",
                &[&token_hash(&key)],
            )?
            .get(0);
        if attempts > 15 {
            limited = true;
            break;
        }
    }
    transaction.commit()?;
    if limited {
        Err(AuthError::Limited)
    } else {
        Ok(())
    }
}

pub(crate) fn record_event(
    transaction: &mut Transaction<'_>,
    account: Option<&str>,
    event: &str,
) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO audit_events(user_id, event) VALUES ($1::text::uuid, $2)",
        &[&account, &event],
    )?;
    Ok(())
}

fn generate_token() -> Result<String, AuthError> {
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy).map_err(|_| AuthError::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(entropy))
}

pub(crate) fn token_hash(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}
