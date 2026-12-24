use postgres::Transaction;
use serde::Serialize;
use subtle::ConstantTimeEq;

use crate::{
    accounts,
    auth::{self, AuthError},
    db::connect_from_environment,
    mfa,
};

#[derive(Serialize)]
pub(crate) struct Session {
    pub id: String,
    pub username: String,
    pub must_change_password: bool,
    pub server_admin: bool,
    pub csrf: String,
    pub mfa_state: String,
    pub administrator: bool,
    pub session_seconds_left: f64,
}

const FIRST_LOGIN: &[&str] = &[
    "/",
    "/account",
    "/account/password",
    "/logout",
    "/session/activity",
];
const ENROLLMENT: &[&str] = &[
    "/",
    "/welcome",
    "/account/mfa",
    "/logout",
    "/session/activity",
];

pub(crate) fn load(
    token: &str,
    path: &str,
    local_setup: bool,
    secure: bool,
    touch: bool,
    csrf: Option<&str>,
) -> Result<Session, AuthError> {
    if token.len() != 43
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(AuthError::Invalid);
    }
    let digest = auth::token_hash(token);
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let minutes = idle_minutes(&mut transaction)?;
    let query = format!(
        "SELECT u.id::text, u.username, u.must_change_password, u.server_admin,
                s.csrf, s.mfa_state, {administrator}, a.user_id IS NOT NULL,
                CASE WHEN u.must_change_password THEN u.password_hash END,
                s.last_seen_at < now() - interval '1 second',
                extract(epoch FROM least(s.expires_at,
                  s.last_seen_at + make_interval(mins => $2)) - now())::float
         FROM sessions s JOIN users u ON s.user_id = u.id
         LEFT JOIN account_mfa a ON a.user_id = u.id
         WHERE s.token_hash = $1 AND s.expires_at > now() AND u.disabled_at IS NULL
           AND s.last_seen_at > now() - make_interval(mins => $2)",
        administrator = mfa::ADMINISTRATOR,
    );
    let row = transaction
        .query_opt(&query, &[&digest, &minutes])?
        .ok_or(AuthError::Invalid)?;
    let mut session = Session {
        id: row.get(0),
        username: row.get(1),
        must_change_password: row.get(2),
        server_admin: row.get(3),
        csrf: row.get(4),
        mfa_state: row.get(5),
        administrator: row.get(6),
        session_seconds_left: row.get(10),
    };
    let first_hash: Option<&str> = row.get(8);
    if let Some(hash) = first_hash {
        if !local_setup
            && (!secure || accounts::verify_password(auth::BOOTSTRAP_PASSWORD, Some(hash))?)
        {
            return Err(AuthError::Invalid);
        }
    }
    if !session.must_change_password
        && session.mfa_state == "password"
        && (row.get::<_, bool>(7) || (session.administrator && mfa::required(&mut transaction)?))
    {
        return Err(AuthError::Invalid);
    }
    if session.must_change_password && !FIRST_LOGIN.contains(&path) {
        return Err(AuthError::Forbidden(
            "Сначала смените начальный пароль в настройках учётной записи.",
        ));
    }
    if !session.must_change_password
        && session.mfa_state == "pending"
        && !ENROLLMENT.contains(&path)
    {
        return Err(AuthError::Forbidden("Завершите настройку второго фактора."));
    }
    if csrf.is_some_and(|provided| !bool::from(provided.as_bytes().ct_eq(session.csrf.as_bytes())))
    {
        return Err(AuthError::Forbidden("Недействительный токен формы."));
    }
    if touch && row.get::<_, bool>(9) {
        let updated = transaction
            .query_opt(
                "UPDATE sessions AS s SET last_seen_at = greatest(s.last_seen_at, now())
             FROM users AS u WHERE s.token_hash = $1 AND s.user_id = u.id AND u.disabled_at IS NULL
               AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(mins => $2)
             RETURNING extract(epoch FROM least(s.expires_at,
                       s.last_seen_at + make_interval(mins => $2)) - now())::float",
                &[&digest, &minutes],
            )?
            .ok_or(AuthError::Invalid)?;
        session.session_seconds_left = updated.get(0);
    }
    transaction.commit()?;
    Ok(session)
}

pub(crate) fn end(session: &Session, token: Option<&str>) -> Result<(), AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    if let Some(token) = token {
        transaction.execute(
            "DELETE FROM sessions WHERE user_id = $1::text::uuid AND token_hash = $2",
            &[&session.id, &auth::token_hash(token)],
        )?;
        auth::record_event(&mut transaction, Some(&session.id), "logout")?;
    } else {
        transaction.execute(
            "DELETE FROM sessions WHERE user_id = $1::text::uuid",
            &[&session.id],
        )?;
        auth::record_event(&mut transaction, Some(&session.id), "sessions_revoked")?;
    }
    transaction.commit()?;
    Ok(())
}

pub(crate) fn idle_minutes(transaction: &mut Transaction<'_>) -> Result<i32, AuthError> {
    Ok(transaction
        .query_one(
            "SELECT minutes FROM session_idle_policy WHERE singleton FOR SHARE",
            &[],
        )?
        .get(0))
}
