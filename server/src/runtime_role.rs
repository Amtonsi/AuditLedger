use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use postgres::Transaction;
use sha2::{Digest, Sha256};

const ROLE: &str = "audit_runtime";
const DEFAULT_ITERATIONS: u32 = 4096;

pub(crate) fn provision(
    transaction: &mut Transaction<'_>,
    password: &str,
    owner_password: Option<&[u8]>,
) -> Result<(), String> {
    if !(43..=128).contains(&password.len())
        || !password
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        || Some(password.as_bytes()) == owner_password
    {
        return Err(
            "Для AUDIT_DB_APP_PASSWORD задайте отдельный случайный URL-безопасный пароль.".into(),
        );
    }
    crate::db::lock_migrations(transaction)?;
    let role = transaction
        .query_opt(
            "SELECT rolcanlogin AND NOT (
                rolsuper OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication
                OR rolbypassrls OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid)
            ) FROM pg_roles r WHERE rolname = $1",
            &[&ROLE],
        )
        .map_err(|_| "Could not inspect the application role")?;
    match role.map(|row| row.get::<_, bool>(0)) {
        Some(false) => {
            return Err(
                "Роль приложения PostgreSQL уже существует с несовместимыми правами.".into(),
            );
        }
        Some(true) => {}
        None => transaction
            .batch_execute("CREATE ROLE audit_runtime LOGIN NOINHERIT")
            .map_err(|_| "Could not create the application role")?,
    }
    let can_change_schema: bool = transaction
        .query_one(
            "SELECT has_schema_privilege($1::name, 'public', 'CREATE') OR
                has_database_privilege($1::name, current_database(), 'CREATE') OR EXISTS (
                    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    JOIN pg_roles r ON r.oid = c.relowner
                    WHERE n.nspname = 'public' AND r.rolname = $1::name
                )",
            &[&ROLE],
        )
        .map_err(|_| "Could not inspect application schema permissions")?
        .get(0);
    if can_change_schema {
        return Err("Роль приложения не должна владеть объектами или создавать их в рабочей схеме PostgreSQL.".into());
    }

    let configured: Option<i32> = transaction
        .query_one(
            "SELECT current_setting('scram_iterations', true)::integer",
            &[],
        )
        .map_err(|_| "Could not read PostgreSQL SCRAM settings")?
        .get(0);
    let iterations = match configured {
        Some(value) if value > 0 => value as u32,
        Some(_) => return Err("PostgreSQL SCRAM iterations must be positive".into()),
        None => DEFAULT_ITERATIONS,
    };
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).map_err(|_| "Could not generate a SCRAM salt")?;
    let verifier = scram_verifier(password, &salt, iterations);
    // Служебная инструкция содержит верификатор SCRAM вместо пароля в открытом виде.
    let grant: String = transaction
        .query_one(
            "SELECT format('GRANT CONNECT ON DATABASE %I TO audit_runtime', current_database())",
            &[],
        )
        .map_err(|_| "Could not prepare the database grant")?
        .get(0);
    transaction
        .batch_execute(&grant)
        .map_err(|_| "Could not grant the application access to the database")?;
    transaction
        .batch_execute(
            "GRANT USAGE ON SCHEMA public TO audit_runtime;
             GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO audit_runtime;
             GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO audit_runtime;
             REVOKE INSERT, UPDATE, DELETE ON public.schema_migrations FROM audit_runtime;
             REVOKE UPDATE, DELETE ON public.audit_events FROM audit_runtime",
        )
        .map_err(|_| "Could not configure application privileges")?;
    transaction
        .batch_execute(&format!("ALTER ROLE audit_runtime PASSWORD '{verifier}'"))
        .map_err(|_| "Could not set the application role password".into())
}

fn scram_verifier(password: &str, salt: &[u8], iterations: u32) -> String {
    let salted_password =
        pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt, iterations);
    let mut client = Hmac::<Sha256>::new_from_slice(&salted_password).expect("valid HMAC key");
    client.update(b"Client Key");
    let stored_key = Sha256::digest(client.finalize().into_bytes());
    let mut server = Hmac::<Sha256>::new_from_slice(&salted_password).expect("valid HMAC key");
    server.update(b"Server Key");
    let server_key = server.finalize().into_bytes();
    format!(
        "SCRAM-SHA-256${iterations}:{}${}:{}",
        STANDARD.encode(salt),
        STANDARD.encode(stored_key),
        STANDARD.encode(server_key),
    )
}

#[cfg(test)]
mod tests {
    use super::scram_verifier;

    #[test]
    fn verifier_matches_independent_hmac_sha256_calculation() {
        assert_eq!(
            scram_verifier("pencil", b"test-salt", 4096),
            concat!(
                "SCRAM-SHA-256$4096:dGVzdC1zYWx0$",
                "jJV2Ea5W6UfctoNGPOmZ58wBE5j0zot40IzKTGFEAzI=:",
                "5owJKtGr1Y0tJhN2UftHWHOHYLlfrQmpM6K6FkDwayA=",
            )
        );
    }
}
