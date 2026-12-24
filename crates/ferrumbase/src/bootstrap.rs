//! Turns an ordinary PostgreSQL database into one Supabase clients and migrations expect.

use std::path::{Path, PathBuf};

use sqlx::{AssertSqlSafe, ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use url::Url;

const ROLES: &str = include_str!("../sql/roles.sql");
const AUTH: &str = include_str!("../sql/auth.sql");
const SCHEMAS: &str = include_str!("../sql/schemas.sql");

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("{}: {source}", path.display())]
    Read { path: PathBuf, source: std::io::Error },
    #[error("migration {name}: {source}")]
    Migration { name: String, source: sqlx::Error },
}

/// Creates the roles, schemas and helpers, and gives the service roles the password in `service_url`.
///
/// `admin_url` MUST log in as a superuser. Safe to run again.
pub async fn bootstrap(admin_url: &str, service_url: &Url) -> Result<(), MigrateError> {
    let mut connection = connect(admin_url).await?;
    let mut tx = connection.begin().await?;
    // Roles are shared by every database, and advisory locks are not.
    sqlx::raw_sql("lock table pg_catalog.pg_authid in share row exclusive mode")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(ROLES).execute(&mut *tx).await?;
    if let Some(password) = service_url.password() {
        let password = percent_encoding::percent_decode_str(password).decode_utf8_lossy();
        for role in [service_url.username(), "supabase_auth_admin"] {
            let statement: String =
                sqlx::query_scalar("select format('alter role %I login password %L', $1, $2)")
                    .bind(role)
                    .bind(&password)
                    .fetch_one(&mut *tx)
                    .await?;
            sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut *tx).await?;
        }
    }
    let has_auth: bool = sqlx::query_scalar("select to_regclass('auth.users') is not null")
        .fetch_one(&mut *tx)
        .await?;
    if !has_auth {
        sqlx::raw_sql("set local search_path = ''; set local check_function_bodies = off")
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(AUTH).execute(&mut *tx).await?;
        sqlx::raw_sql("set local search_path to default; set local check_function_bodies = on")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::raw_sql(SCHEMAS).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Applies the `<version>_<name>.sql` files of `directory` that have not run, in order, each in its own transaction.
///
/// Returns the names of those it applied.
pub async fn migrate(admin_url: &str, directory: &Path) -> Result<Vec<String>, MigrateError> {
    let mut files = migration_files(directory)
        .map_err(|source| MigrateError::Read { path: directory.to_owned(), source })?;
    files.sort();
    let mut connection = connect(admin_url).await?;
    let done: Vec<String> =
        sqlx::query_scalar("select version from supabase_migrations.schema_migrations")
            .fetch_all(&mut connection)
            .await?;
    let mut applied = vec![];
    for (version, name, path) in files {
        if done.contains(&version) {
            continue;
        }
        let sql =
            std::fs::read_to_string(&path).map_err(|source| MigrateError::Read { path, source })?;
        let file = format!("{version}_{name}");
        apply(&mut connection, &version, &name, &sql)
            .await
            .map_err(|source| MigrateError::Migration { name: file.clone(), source })?;
        applied.push(file);
    }
    Ok(applied)
}

async fn connect(url: &str) -> Result<PgConnection, sqlx::Error> {
    url.parse::<PgConnectOptions>()?.disable_statement_logging().connect().await
}

async fn apply(
    connection: &mut PgConnection,
    version: &str,
    name: &str,
    sql: &str,
) -> Result<(), sqlx::Error> {
    // What one migration sets for its session is not meant for the next, nor for the ledger.
    const FRESH: &str = r#"reset session authorization; reset role; reset all; set search_path = "$user", public, extensions"#;
    let mut tx = connection.begin().await?;
    sqlx::raw_sql(FRESH).execute(&mut *tx).await?;
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(&mut *tx).await?;
    sqlx::raw_sql(FRESH).execute(&mut *tx).await?;
    sqlx::query(
        "insert into supabase_migrations.schema_migrations (version, name, statements) values ($1, $2, array[$3])",
    )
    .bind(version)
    .bind(name)
    .bind(sql)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Version, name and path of each migration; other files are left alone, as the CLI does.
fn migration_files(directory: &Path) -> std::io::Result<Vec<(String, String, PathBuf)>> {
    let mut files = vec![];
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        let parts = file
            .strip_suffix(".sql")
            .and_then(|stem| stem.split_once('_'))
            .filter(|(version, _)| version.bytes().all(|b| b.is_ascii_digit()))
            .map(|(version, name)| (version.to_owned(), name.to_owned()));
        if let Some((version, name)) = parts {
            files.push((version, name, path));
        }
    }
    Ok(files)
}
