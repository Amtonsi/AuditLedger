use minijinja::context;
use postgres::Transaction;
use serde::Deserialize;
use serde_json::json;

use crate::{
    accounts,
    auth::{self, AuthError},
    db::connect_from_environment,
    maintenance, mfa,
    sessions::Session,
    views,
};

pub(crate) const MIN_IDLE_MINUTES: i32 = 1;
pub(crate) const MAX_IDLE_MINUTES: i32 = auth::SESSION_SECONDS / 60;

fn query_flag<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    match String::deserialize(deserializer)?.as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" | "" => Ok(false),
        _ => Err(serde::de::Error::custom("Ожидается признак 0 или 1.")),
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct SecurityQuery {
    #[serde(deserialize_with = "query_flag")]
    pub saved: bool,
    #[serde(deserialize_with = "query_flag")]
    pub change: bool,
    #[serde(deserialize_with = "query_flag")]
    pub timeout_saved: bool,
}

#[derive(Deserialize)]
pub(crate) struct TimeoutForm {
    pub csrf: String,
    pub minutes: i32,
}

#[derive(Deserialize)]
pub(crate) struct PolicyForm {
    pub csrf: String,
    pub mode: String,
    pub password: String,
    pub otp: String,
}

#[derive(Deserialize)]
pub(crate) struct ConnectForm {
    pub csrf: String,
    pub password: String,
    #[serde(default)]
    pub otp: String,
    #[serde(default)]
    pub ticket: String,
}

pub(crate) fn page(
    user: &Session,
    query: &SecurityQuery,
    error: Option<&str>,
    enrollment: Option<(&str, &str)>,
    recovery: Option<&[String]>,
) -> Result<minijinja::Value, AuthError> {
    maintenance::require_admin(user)?;
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    let required = mfa::required(&mut transaction)?;
    let idle_minutes = crate::sessions::idle_minutes(&mut transaction)?;
    let has_mfa = transaction
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM account_mfa WHERE user_id = $1::text::uuid)",
            &[&user.id],
        )?
        .get::<_, bool>(0);
    transaction.commit()?;
    let mut user = serde_json::to_value(user).map_err(|_| AuthError::Unavailable)?;
    user["has_mfa"] = json!(has_mfa);
    Ok(
        context!(request => views::request("/settings/security"), user => user,
        required => required, saved => query.saved, error => error,
        change => query.change, setup_key => enrollment.map(|(key, _)| key),
        ticket => enrollment.map(|(_, ticket)| ticket), recovery => recovery,
        timeout_saved => query.timeout_saved, idle_minutes => idle_minutes,
        min_idle => MIN_IDLE_MINUTES, max_idle => MAX_IDLE_MINUTES),
    )
}

pub(crate) fn set_idle_minutes(user: &Session, minutes: i32) -> Result<(), AuthError> {
    maintenance::require_admin(user)?;
    if !(MIN_IDLE_MINUTES..=MAX_IDLE_MINUTES).contains(&minutes) {
        return Err(AuthError::InvalidInput(format!(
            "Укажите время автоматического выхода от {MIN_IDLE_MINUTES} до {MAX_IDLE_MINUTES} минут.",
        )));
    }
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    transaction
        .query_opt(
            "SELECT 1 FROM users WHERE id = $1::text::uuid AND server_admin
         AND disabled_at IS NULL AND NOT must_change_password FOR UPDATE",
            &[&user.id],
        )?
        .ok_or(AuthError::Forbidden("Требуется администратор сервера."))?;
    let previous: i32 = transaction
        .query_one(
            "SELECT minutes FROM session_idle_policy WHERE singleton FOR UPDATE",
            &[],
        )?
        .get(0);
    if previous != minutes {
        transaction.execute(
            "DELETE FROM sessions WHERE last_seen_at <= now() - make_interval(mins => $1)",
            &[&previous.min(minutes)],
        )?;
        transaction.execute(
            "UPDATE session_idle_policy SET minutes = $1 WHERE singleton",
            &[&minutes],
        )?;
        auth::record_event(
            &mut transaction,
            Some(&user.id),
            "session_idle_timeout_changed",
        )?;
    }
    transaction.commit()?;
    Ok(())
}

fn reconfirm(
    transaction: &mut Transaction<'_>,
    user: &Session,
    password: &str,
    otp: &str,
) -> Result<(), AuthError> {
    let query = format!(
        "SELECT u.password_hash, u.server_admin FROM users u
         WHERE u.id = $1::text::uuid AND u.disabled_at IS NULL AND NOT u.must_change_password FOR UPDATE",
    );
    let account = transaction
        .query_opt(&query, &[&user.id])?
        .ok_or(AuthError::Forbidden("Недостаточно прав для этой операции."))?;
    if !account.get::<_, bool>(1) {
        return Err(AuthError::Forbidden("Недостаточно прав для этой операции."));
    }
    if user.mfa_state != "verified" {
        return Err(AuthError::Forbidden(
            "Сначала подключите второй фактор и войдите с ним.",
        ));
    }
    if password.chars().count() > 256 || !accounts::verify_password(password, Some(account.get(0)))?
    {
        return Err(AuthError::InvalidCurrentPassword);
    }
    if otp.len() != 6
        || !otp.bytes().all(|byte| byte.is_ascii_digit())
        || !matches!(
            mfa::verify(transaction, &user.id, otp)?,
            Some(mfa::Factor::Totp)
        )
    {
        return Err(AuthError::InvalidInput(
            "Введите свежий шестизначный код из приложения-аутентификатора.".into(),
        ));
    }
    Ok(())
}

pub(crate) fn set_policy(
    user: &Session,
    required: bool,
    password: &str,
    otp: &str,
    address: &str,
) -> Result<(), AuthError> {
    maintenance::require_admin(user)?;
    auth::rate_limit(&user.username, address, "mfa-settings:")?;
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    if mfa::required_for_update(&mut transaction)? == required {
        return Ok(());
    }
    reconfirm(&mut transaction, user, password, otp)?;
    mfa::write_policy(&mut transaction, &user.id, required)?;
    transaction.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    fn field<'a>(html: &'a str, marker: &str, terminator: &str) -> &'a str {
        let start = html
            .find(marker)
            .unwrap_or_else(|| panic!("missing {marker}: {html}"))
            + marker.len();
        let end = html[start..].find(terminator).unwrap() + start;
        &html[start..end]
    }

    fn totp(secret: &[u8], step: u64) -> String {
        use hmac::{Hmac, Mac};
        use sha1::Sha1;
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).unwrap();
        mac.update(&step.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let offset = usize::from(digest[19] & 15);
        let value =
            u32::from_be_bytes(digest[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        format!("{:06}", value % 1_000_000)
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn security_http_timeout_policy_and_initial_mfa_enrollment() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        let password = "длинная фраза администратора";
        let hash = crate::accounts::new_password_hash(password).unwrap();
        database.execute(
            "INSERT INTO users(username, password_hash, server_admin) VALUES ('qa_security', $1, true)
             ON CONFLICT (username) DO UPDATE SET password_hash = $1, server_admin = true,
             must_change_password = false, disabled_at = NULL", &[&hash],
        ).unwrap();
        database.execute(
            "INSERT INTO users(username, password_hash) VALUES ('qa_security_observer', 'unused')
             ON CONFLICT (username) DO UPDATE SET server_admin = false, disabled_at = NULL, must_change_password = false", &[],
        ).unwrap();
        let owner: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_security'",
                &[],
            )
            .unwrap()
            .get(0);
        let observer: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_security_observer'",
                &[],
            )
            .unwrap()
            .get(0);
        database
            .execute(
                "DELETE FROM account_mfa WHERE user_id = $1::text::uuid",
                &[&owner],
            )
            .unwrap();
        database
            .execute(
                "UPDATE administrator_mfa_policy SET required = NULL WHERE singleton",
                &[],
            )
            .unwrap();
        database
            .execute(
                "UPDATE session_idle_policy SET minutes = 5 WHERE singleton",
                &[],
            )
            .unwrap();
        let owner_token = "j".repeat(43);
        let observer_token = "f".repeat(43);
        let csrf = "q".repeat(43);
        for (token, account) in [(&owner_token, &owner), (&observer_token, &observer)] {
            database
                .execute(
                    "DELETE FROM sessions WHERE token_hash = $1",
                    &[&crate::auth::token_hash(token)],
                )
                .unwrap();
            database
                .execute(
                    "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
                 VALUES ($1, $2::text::uuid, $3, now() + interval '1 hour', 'password')",
                    &[&crate::auth::token_hash(token), account, &csrf],
                )
                .unwrap();
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("security-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let key = root.join("mfa.key");
        std::fs::write(&key, [41u8; 32]).unwrap();
        unsafe {
            std::env::set_var("AUDIT_MFA_KEY_FILE", &key);
        }
        let local = axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49155)));
        let mut ticket = String::new();
        let mut enrollment_secret = Vec::new();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let request = |method: &str, uri: String, token: &str, body: String| {
                let app = app.clone();
                let token = token.to_owned();
                let method = method.parse::<axum::http::Method>().unwrap();
                async move {
                    app.oneshot(
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header(header::HOST, "localhost")
                            .header(header::COOKIE, format!("audit_session={token}"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .extension(local)
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                }
            };
            let denied = request(
                "GET",
                "/settings/security".into(),
                &observer_token,
                String::new(),
            )
            .await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            let page = request(
                "GET",
                "/settings/security?change=1".into(),
                &owner_token,
                String::new(),
            )
            .await;
            assert_eq!(page.status(), StatusCode::OK);
            let page = String::from_utf8(
                to_bytes(page.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(
                page.contains("Подключите приложение-аутентификатор"),
                "{page}"
            );
            assert!(
                page.contains("action=\"/settings/security/session-timeout\""),
                "{page}"
            );
            let invalid = request(
                "POST",
                "/settings/security/session-timeout".into(),
                &owner_token,
                format!("csrf={csrf}&minutes=0"),
            )
            .await;
            assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let saved = request(
                "POST",
                "/settings/security/session-timeout".into(),
                &owner_token,
                format!("csrf={csrf}&minutes=7"),
            )
            .await;
            assert_eq!(saved.status(), StatusCode::SEE_OTHER);
            let wrong_csrf = request(
                "POST",
                "/settings/security".into(),
                &owner_token,
                "csrf=wrong&mode=required&password=x&otp=123456".into(),
            )
            .await;
            assert_eq!(wrong_csrf.status(), StatusCode::FORBIDDEN);
            let wrong_password = request(
                "POST",
                "/settings/security/mfa/connect".into(),
                &owner_token,
                format!("csrf={csrf}&password=wrong&otp=&ticket="),
            )
            .await;
            assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
            let prepared = request(
                "POST",
                "/settings/security/mfa/connect".into(),
                &owner_token,
                format!("csrf={csrf}&password={password}&otp=&ticket="),
            )
            .await;
            assert_eq!(prepared.status(), StatusCode::OK);
            let prepared = String::from_utf8(
                to_bytes(prepared.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            let setup = field(
                &prepared,
                "id=\"mfa-setup-key\" class=\"security-setup-key\" value=\"",
                "\"",
            );
            ticket = field(&prepared, "name=\"ticket\" value=\"", "\"").to_owned();
            assert_eq!(ticket.len(), 76);
            let secret = data_encoding::BASE32.decode(setup.as_bytes()).unwrap();
            assert_eq!(secret.len(), 20);
            let wrong_code = request(
                "POST",
                "/settings/security/mfa/connect".into(),
                &owner_token,
                format!("csrf={csrf}&password={password}&otp=000000&ticket={ticket}"),
            )
            .await;
            assert_eq!(wrong_code.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                / 30;
            let code = totp(&secret, now);
            let confirmed = request(
                "POST",
                "/settings/security/mfa/connect".into(),
                &owner_token,
                format!("csrf={csrf}&password={password}&otp={code}&ticket={ticket}"),
            )
            .await;
            assert_eq!(confirmed.status(), StatusCode::OK);
            let confirmed = String::from_utf8(
                to_bytes(confirmed.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            let recovery = field(&confirmed, "<pre class=\"security-recovery\">", "</pre>");
            assert_eq!(recovery.split_whitespace().count(), 8, "{confirmed}");
            assert!(
                recovery
                    .split_whitespace()
                    .all(|code| code.len() == 32
                        && code.bytes().all(|byte| byte.is_ascii_hexdigit()))
            );
            enrollment_secret = secret;
        });
        database
            .execute(
                "UPDATE account_mfa SET last_step = -1 WHERE user_id = $1::text::uuid",
                &[&owner],
            )
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 30;
        let code = totp(&enrollment_secret, now);
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let disabled = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/security")
                        .header(header::HOST, "localhost")
                        .header(header::COOKIE, format!("audit_session={owner_token}"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(local)
                        .body(Body::from(format!(
                            "csrf={csrf}&mode=optional&password={password}&otp={code}"
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                disabled.status(),
                StatusCode::SEE_OTHER,
                "{}",
                String::from_utf8(
                    to_bytes(disabled.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec()
                )
                .unwrap()
            );
        });
        assert_eq!(
            database
                .query_one(
                    "SELECT minutes FROM session_idle_policy WHERE singleton",
                    &[]
                )
                .unwrap()
                .get::<_, i32>(0),
            7
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT required FROM administrator_mfa_policy WHERE singleton",
                    &[]
                )
                .unwrap()
                .get::<_, Option<bool>>(0),
            Some(false)
        );
        assert!(database.query_one("SELECT activated_at IS NOT NULL, cardinality(recovery_hashes) = 8 FROM account_mfa WHERE user_id = $1::text::uuid", &[&owner]).unwrap().get::<_, bool>(0));
        assert!(database.query_one("SELECT activated_at IS NOT NULL, cardinality(recovery_hashes) = 8 FROM account_mfa WHERE user_id = $1::text::uuid", &[&owner]).unwrap().get::<_, bool>(1));
        unsafe {
            std::env::remove_var("AUDIT_MFA_KEY_FILE");
        }
        let _ = std::fs::remove_dir_all(&root);
        database
            .execute(
                "UPDATE session_idle_policy SET minutes = 5 WHERE singleton",
                &[],
            )
            .unwrap();
        database
            .execute(
                "UPDATE administrator_mfa_policy SET required = NULL WHERE singleton",
                &[],
            )
            .unwrap();
    }
}
