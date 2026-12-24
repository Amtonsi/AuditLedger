use minijinja::context;
use postgres::Transaction;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    accounts,
    auth::{self, AuthError},
    db::connect_from_environment,
    maintenance,
    sessions::Session,
    views,
};

fn default_page() -> u32 {
    1
}
fn positive_page<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let page = u32::deserialize(deserializer)?;
    if page == 0 {
        Err(serde::de::Error::custom(
            "Номер страницы должен быть положительным.",
        ))
    } else {
        Ok(page)
    }
}

#[derive(Deserialize)]
#[serde(default)]
pub(crate) struct UsersQuery {
    pub q: String,
    #[serde(default = "default_page", deserialize_with = "positive_page")]
    pub page: u32,
    pub saved: bool,
}

impl Default for UsersQuery {
    fn default() -> Self {
        Self {
            q: String::new(),
            page: 1,
            saved: false,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct CreateUserForm {
    pub csrf: String,
    pub username: String,
    pub password: String,
    pub confirmation: String,
    pub role: String,
}

#[derive(Deserialize)]
pub(crate) struct EditUserForm {
    pub csrf: String,
    pub username: String,
    pub role: String,
    pub enabled: String,
}

pub(crate) fn administrator(role: &str) -> Result<bool, AuthError> {
    match role {
        "user" => Ok(false),
        "administrator" => Ok(true),
        _ => Err(invalid("Выберите роль пользователя.")),
    }
}

pub(crate) fn enabled(value: &str) -> Result<bool, AuthError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(invalid("Выберите состояние доступа.")),
    }
}

pub(crate) fn page(
    user: &Session,
    query: &UsersQuery,
    error: Option<&str>,
    saved: bool,
) -> Result<minijinja::Value, AuthError> {
    maintenance::require_admin(user)?;
    let search = query.q.trim();
    if search.chars().count() > 64 {
        return Err(invalid("Поисковый запрос не должен превышать 64 символа."));
    }
    let offset = i64::from(query.page - 1) * 50;
    let mut database = connect_from_environment()?;
    let accounts: Vec<_> = database.query(
        "SELECT id::text, username, server_admin, must_change_password, disabled_at IS NOT NULL
         FROM users WHERE strpos(lower(username), lower($1)) > 0 OR $1 = ''
         ORDER BY lower(username), id LIMIT 51 OFFSET $2",
        &[&search, &offset],
    )?.into_iter().map(|row| json!({
        "id": row.get::<_, &str>(0), "username": row.get::<_, String>(1),
        "server_admin": row.get::<_, bool>(2), "must_change_password": row.get::<_, bool>(3),
        "disabled_at": row.get::<_, bool>(4),
    })).collect();
    let has_more = accounts.len() > 50;
    Ok(
        context!(request => views::request("/settings/users"), user => user,
        accounts => &accounts[..accounts.len().min(50)], search => search,
        page_number => query.page, has_more => has_more, saved => saved,
        error => error),
    )
}

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn username(value: &str) -> Result<&str, AuthError> {
    let value = value.trim();
    accounts::validate_username(value).map_err(|_| {
        invalid(
            "Имя пользователя должно содержать от 2 до 64 латинских букв, цифр или символов . _ -",
        )
    })?;
    Ok(value)
}

fn lock_administrator(transaction: &mut Transaction<'_>, actor: &str) -> Result<(), AuthError> {
    transaction.execute("SELECT pg_advisory_xact_lock(80477114)", &[])?;
    transaction
        .query_opt(
            "SELECT 1 FROM users WHERE id = $1::text::uuid AND server_admin
         AND disabled_at IS NULL AND NOT must_change_password FOR UPDATE",
            &[&actor],
        )?
        .ok_or(AuthError::Forbidden("Требуется администратор сервера."))?;
    Ok(())
}

fn account_database_error(error: postgres::Error) -> AuthError {
    if error.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION) {
        AuthError::ConflictOwned("Это имя пользователя уже занято.".into())
    } else {
        error.into()
    }
}

pub(crate) fn create(
    actor: &str,
    name: &str,
    password: &str,
    confirmation: &str,
    administrator: bool,
) -> Result<String, AuthError> {
    let name = username(name)?;
    let blocklist = accounts::blocklist_path();
    accounts::validate_password(name, password, confirmation, blocklist.as_deref())
        .map_err(invalid)?;
    let password = Zeroizing::new(password.to_owned());
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    lock_administrator(&mut transaction, actor)?;
    let hash = accounts::new_password_hash(&password)?;
    let account: String = transaction
        .query_one(
            "INSERT INTO users(username, password_hash, must_change_password, server_admin)
         VALUES ($1, $2, true, $3) RETURNING id::text",
            &[&name, &hash, &administrator],
        )
        .map_err(account_database_error)?
        .get(0);
    auth::record_event(&mut transaction, Some(&account), "account_created")?;
    auth::record_event(&mut transaction, Some(actor), "account_created")?;
    transaction.commit()?;
    Ok(account)
}

pub(crate) fn edit(
    actor: &str,
    target: &str,
    name: &str,
    administrator: bool,
    enabled: bool,
) -> Result<(), AuthError> {
    let name = username(name)?;
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    lock_administrator(&mut transaction, actor)?;
    let account = transaction
        .query_opt(
            "SELECT server_admin FROM users WHERE id = $1::text::uuid FOR UPDATE",
            &[&target],
        )?
        .ok_or(AuthError::NotFound("Учётная запись не найдена."))?;
    if actor == target && (!administrator || !enabled) {
        return Err(invalid(
            "Свою учётную запись администратора нельзя заблокировать или понизить в правах.",
        ));
    }
    transaction.execute(
        "UPDATE users SET username = $1, server_admin = $2,
         disabled_at = CASE WHEN $3 THEN NULL ELSE coalesce(disabled_at, now()) END WHERE id = $4::text::uuid",
        &[&name, &administrator, &enabled, &target],
    ).map_err(account_database_error)?;
    if !enabled || account.get::<_, bool>(0) != administrator {
        transaction.execute(
            "DELETE FROM sessions WHERE user_id = $1::text::uuid",
            &[&target],
        )?;
    }
    auth::record_event(&mut transaction, Some(target), "account_updated")?;
    if actor != target {
        auth::record_event(&mut transaction, Some(actor), "account_updated")?;
    }
    transaction.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn users_http_routes_cover_permissions_search_and_secure_account_creation() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        for (name, administrator) in [("qa_http_owner", true), ("qa_http_observer", false)] {
            database.execute(
                "INSERT INTO users(username, password_hash, server_admin) VALUES ($1, 'unused', $2)
                 ON CONFLICT (username) DO UPDATE SET server_admin = $2, disabled_at = NULL, must_change_password = false",
                &[&name, &administrator],
            ).unwrap();
        }
        let owner: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_http_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let observer: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_http_observer'",
                &[],
            )
            .unwrap()
            .get(0);
        for suffix in (0..52).map(|index| format!("{index:02}")) {
            database.execute(
                "INSERT INTO users(username, password_hash) VALUES ($1, 'unused') ON CONFLICT DO NOTHING",
                &[&format!("qa_page_{suffix}")],
            ).unwrap();
        }
        let owner_token = "n".repeat(43);
        let observer_token = "b".repeat(43);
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
                 VALUES ($1, $2::text::uuid, 'users-csrf', now() + interval '1 hour', 'verified')",
                    &[&crate::auth::token_hash(token), account],
                )
                .unwrap();
        }
        let local = axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49156)));
        let remote =
            axum::extract::ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 10], 49156)));
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{body::{Body, to_bytes}, http::{Request, StatusCode, header}};
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let request = |method: &str, uri: String, token: &str, address: axum::extract::ConnectInfo<std::net::SocketAddr>, body: String, tls: bool| {
                let app = app.clone();
                let token = token.to_owned();
                let method = method.parse::<axum::http::Method>().unwrap();
                async move {
                    let mut request = Request::builder().method(method).uri(uri)
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(address);
                    if tls { request = request.header("x-forwarded-proto", "https"); }
                    app.oneshot(request.body(Body::from(body)).unwrap()).await.unwrap()
                }
            };
            let denied = request("GET", "/settings/users".into(), &observer_token, local, String::new(), false).await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            let page = request("GET", "/settings/users?q=qa_page&page=2".into(), &owner_token, local, String::new(), false).await;
            assert_eq!(page.status(), StatusCode::OK);
            let page = String::from_utf8(to_bytes(page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(page.contains("qa_page_51"), "{page}");
            assert!(!page.contains(">qa_page_01<"), "{page}");
            assert!(page.contains("Страница 2"), "{page}");
            assert!(page.contains("name=\"csrf\""), "{page}");
            let invalid_page = request("GET", "/settings/users?page=0".into(), &owner_token, local, String::new(), false).await;
            assert_eq!(invalid_page.status(), StatusCode::BAD_REQUEST);
            let wrong_csrf = request("POST", "/settings/users".into(), &owner_token, local,
                "csrf=wrong&username=qa_http_created&password=%D0%B4%D0%BB%D0%B8%D0%BD%D0%BD%D0%B0%D1%8F%20%D1%84%D1%80%D0%B0%D0%B7%D0%B0%20%D0%B4%D0%BB%D1%8F%20%D0%B2%D1%85%D0%BE%D0%B4%D0%B0&confirmation=%D0%B4%D0%BB%D0%B8%D0%BD%D0%BD%D0%B0%D1%8F%20%D1%84%D1%80%D0%B0%D0%B7%D0%B0%20%D0%B4%D0%BB%D1%8F%20%D0%B2%D1%85%D0%BE%D0%B4%D0%B0&role=user".into(), false).await;
            assert_eq!(wrong_csrf.status(), StatusCode::FORBIDDEN);
            let form = "csrf=users-csrf&username=qa_http_created&password=%D0%B4%D0%BB%D0%B8%D0%BD%D0%BD%D0%B0%D1%8F%20%D1%84%D1%80%D0%B0%D0%B7%D0%B0%20%D0%B4%D0%BB%D1%8F%20%D0%B2%D1%85%D0%BE%D0%B4%D0%B0&confirmation=%D0%B4%D0%BB%D0%B8%D0%BD%D0%BD%D0%B0%D1%8F%20%D1%84%D1%80%D0%B0%D0%B7%D0%B0%20%D0%B4%D0%BB%D1%8F%20%D0%B2%D1%85%D0%BE%D0%B4%D0%B0&role=user";
            let insecure = request("POST", "/settings/users".into(), &owner_token, remote, form.into(), false).await;
            assert_eq!(insecure.status(), StatusCode::FORBIDDEN);
            // Перенаправленный HTTPS считается доверенным только от обратного прокси на loopback, но не от удалённого клиента.
            let created = request("POST", "/settings/users".into(), &owner_token, local, form.into(), true).await;
            assert_eq!(created.status(), StatusCode::SEE_OTHER);
            assert_eq!(created.headers()[header::LOCATION], "/settings/users?saved=1");
            let duplicate = request("POST", "/settings/users".into(), &owner_token, local, form.into(), true).await;
            assert_eq!(duplicate.status(), StatusCode::CONFLICT);
            let body = String::from_utf8(to_bytes(duplicate.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(body.contains("Это имя пользователя уже занято."), "{body}");
            let edited = request("POST", format!("/settings/users/{observer}"), &owner_token, local,
                "csrf=users-csrf&username=qa_http_observer&role=administrator&enabled=true".into(), false).await;
            assert_eq!(edited.status(), StatusCode::SEE_OTHER);
            let demoted = request("POST", format!("/settings/users/{owner}"), &owner_token, local,
                "csrf=users-csrf&username=qa_http_owner&role=user&enabled=true".into(), false).await;
            assert_eq!(demoted.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let invalid_role = request("POST", "/settings/users".into(), &owner_token, local,
                "csrf=users-csrf&username=qa_http_other&password=x&confirmation=x&role=owner".into(), true).await;
            assert_eq!(invalid_role.status(), StatusCode::UNPROCESSABLE_ENTITY);
        });
        let account = database.query_one(
            "SELECT server_admin, must_change_password FROM users WHERE username = 'qa_http_created'", &[],
        ).unwrap();
        assert!(!account.get::<_, bool>(0));
        assert!(account.get::<_, bool>(1));
        for name in ["qa_http_created", "qa_http_other"] {
            database.execute(
                "DELETE FROM audit_events WHERE user_id IN (SELECT id FROM users WHERE username = $1)",
                &[&name],
            ).unwrap();
            database
                .execute("DELETE FROM users WHERE username = $1", &[&name])
                .unwrap();
        }
        database
            .execute(
                "UPDATE users SET server_admin = false WHERE id = $1::text::uuid",
                &[&observer],
            )
            .unwrap();
    }
    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn administrator_account_lifecycle_preserves_security_invariants() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        for (name, administrator) in [
            ("qa_lifecycle_owner", true),
            ("qa_lifecycle_observer", false),
        ] {
            database.execute(
                "INSERT INTO users(username, password_hash, server_admin) VALUES ($1, 'unused', $2)
                 ON CONFLICT (username) DO UPDATE SET password_hash = 'unused', server_admin = $2,
                     disabled_at = NULL, must_change_password = false",
                &[&name, &administrator]).unwrap();
        }
        let actor: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_lifecycle_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let observer: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_lifecycle_observer'",
                &[],
            )
            .unwrap()
            .get(0);

        assert!(
            super::create(
                &observer,
                "qa_managed",
                "длинная фраза для входа",
                "длинная фраза для входа",
                true
            )
            .is_err()
        );
        let target = super::create(
            &actor,
            "qa_managed",
            "длинная фраза для входа",
            "длинная фраза для входа",
            true,
        )
        .unwrap();
        let created = database.query_one(
            "SELECT server_admin, must_change_password, disabled_at IS NULL FROM users WHERE id = $1::text::uuid",
            &[&target]).unwrap();
        assert!(created.get::<_, bool>(0));
        assert!(created.get::<_, bool>(1));
        assert!(created.get::<_, bool>(2));
        assert!(
            super::create(
                &actor,
                "qa_managed",
                "длинная фраза для входа",
                "длинная фраза для входа",
                false,
            )
            .is_err()
        );

        database.execute(
            "INSERT INTO sessions(token_hash, user_id, csrf, expires_at)
             SELECT 'managed-session', id, 'managed-csrf', now() + interval '1 hour' FROM users WHERE id = $1::text::uuid",
            &[&target]).unwrap();
        super::edit(&actor, &target, "qa_managed_renamed", false, false).unwrap();
        let edited = database.query_one(
            "SELECT username, server_admin, disabled_at IS NOT NULL FROM users WHERE id = $1::text::uuid",
            &[&target]).unwrap();
        assert_eq!(edited.get::<_, String>(0), "qa_managed_renamed");
        assert!(!edited.get::<_, bool>(1));
        assert!(edited.get::<_, bool>(2));
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM sessions WHERE user_id = $1::text::uuid",
                    &[&target]
                )
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        assert!(super::edit(&actor, &actor, "qa_lifecycle_owner", false, true).is_err());

        database
            .execute(
                "DELETE FROM audit_events WHERE user_id = $1::text::uuid",
                &[&target],
            )
            .unwrap();
        database
            .execute("DELETE FROM users WHERE id = $1::text::uuid", &[&target])
            .unwrap();
    }
}
