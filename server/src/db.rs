use std::{collections::BTreeMap, env, time::Duration};

use native_tls::TlsConnector;
use postgres::{Client, Config, Transaction};
use postgres_native_tls::MakeTlsConnector;
use sha2::{Digest, Sha256};

struct Migration {
    name: &'static str,
    sql: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/migration_manifest.rs"));

impl Migration {
    fn checksum(&self) -> String {
        format!("{:x}", Sha256::digest(self.sql.replace("\r\n", "\n")))
    }
}

fn ensure_known_history(
    migrations: &[Migration],
    applied: &BTreeMap<String, String>,
) -> Result<(), String> {
    let unknown: Vec<_> = applied
        .keys()
        .filter(|name| {
            !migrations
                .iter()
                .any(|migration| migration.name == name.as_str())
        })
        .map(String::as_str)
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Package lacks applied database migrations: {}",
            unknown.join(", ")
        ))
    }
}

fn migration_plan<'a>(
    migrations: &'a [Migration],
    applied: &BTreeMap<String, String>,
) -> Result<Vec<&'a Migration>, String> {
    ensure_known_history(migrations, applied)?;
    let mut pending = Vec::new();
    for migration in migrations {
        if let Some(checksum) = applied.get(migration.name) {
            if checksum != &migration.checksum() {
                return Err(format!("Applied migration changed: {}", migration.name));
            }
        } else {
            pending.push(migration);
        }
    }
    Ok(pending)
}

pub(crate) fn embedded_migration_count() -> usize {
    MIGRATIONS.len()
}

pub fn migrate(provision_runtime: bool) -> Result<usize, String> {
    let uri = env::var("AUDIT_DATABASE_URL").map_err(|_| "Set AUDIT_DATABASE_URL".to_owned())?;
    let mut db = connect(&uri)?;
    let mut transaction = db
        .transaction()
        .map_err(|_| "Could not start migration transaction")?;
    let count = apply_migrations(&mut transaction)?;
    transaction
        .commit()
        .map_err(|_| "Could not commit migrations")?;
    if provision_runtime {
        let settings: Config = uri
            .parse()
            .map_err(|_| "Invalid PostgreSQL connection settings")?;
        let password = env::var("AUDIT_DB_APP_PASSWORD").unwrap_or_default();
        let mut transaction = db
            .transaction()
            .map_err(|_| "Could not start role provisioning")?;
        crate::runtime_role::provision(&mut transaction, &password, settings.get_password())?;
        transaction
            .commit()
            .map_err(|_| "Could not commit role provisioning")?;
    }
    Ok(count)
}

pub(crate) fn connect_from_environment() -> Result<Client, String> {
    let uri = env::var("AUDIT_DATABASE_URL").map_err(|_| "Set AUDIT_DATABASE_URL")?;
    connect(&uri)
}

fn connect(uri: &str) -> Result<Client, String> {
    let mut settings: Config = uri
        .parse()
        .map_err(|_| "Invalid PostgreSQL connection settings".to_owned())?;
    settings
        .connect_timeout(Duration::from_secs(5))
        .options("-c statement_timeout=15000 -c lock_timeout=5000");
    let tls = TlsConnector::new().map_err(|_| "Could not initialize PostgreSQL TLS".to_owned())?;
    settings
        .connect(MakeTlsConnector::new(tls))
        .map_err(|_| "Could not connect to PostgreSQL".to_owned())
}

pub(crate) fn lock_migrations(transaction: &mut Transaction<'_>) -> Result<(), String> {
    // Согласуем работу с существующим установщиком и любыми старыми процессами сервера.
    transaction
        .query_one("SELECT pg_advisory_xact_lock(80477101)", &[])
        .map(|_| ())
        .map_err(|_| "Could not acquire the migration lock".to_owned())
}

fn apply_migrations(transaction: &mut Transaction<'_>) -> Result<usize, String> {
    lock_migrations(transaction)?;
    transaction
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                name text PRIMARY KEY, sha256 text NOT NULL,
                installed_at timestamptz NOT NULL DEFAULT now()
            )",
        )
        .map_err(|_| "Could not prepare migration history")?;
    let history = transaction
        .query("SELECT name, sha256 FROM schema_migrations", &[])
        .map_err(|_| "Could not read migration history")?;
    let applied = history
        .into_iter()
        .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
        .collect::<Result<BTreeMap<String, String>, postgres::Error>>()
        .map_err(|_| "Invalid migration history in PostgreSQL")?;

    let pending = migration_plan(MIGRATIONS, &applied)?;
    for migration in &pending {
        transaction.batch_execute(migration.sql).map_err(|error| {
            let code = error.code().map_or("unavailable", |code| code.code());
            format!("Migration {} failed (SQLSTATE {code})", migration.name)
        })?;
        transaction
            .execute(
                "INSERT INTO schema_migrations (name, sha256) VALUES ($1, $2)",
                &[&migration.name, &migration.checksum()],
            )
            .map_err(|_| format!("Could not record migration {}", migration.name))?;
    }
    Ok(pending.len())
}

#[cfg(test)]
#[path = "db_tests.rs"]
mod tests;
