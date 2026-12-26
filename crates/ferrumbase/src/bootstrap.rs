//! Turns an ordinary PostgreSQL database into one Supabase clients and migrations expect.

use std::path::{Path, PathBuf};

use sqlx::{AssertSqlSafe, ConnectOptions, Connection, PgConnection};
use url::Url;

use crate::auth::EncryptionKeys;
use crate::db;

const ROLES: &str = include_str!("../sql/roles.sql");
const AUTH: &str = include_str!("../sql/auth.sql");
const SCHEMAS: &str = include_str!("../sql/schemas.sql");
const REALTIME: &str = include_str!("../sql/realtime.sql");

/// What takes the place of an extension, by the schema it fills. The server does the work behind them.
const EXTENSIONS: [(&str, Option<&str>, &str); 5] = [
    ("net", Some("pg_net"), include_str!("../sql/net.sql")),
    ("supabase_functions", None, include_str!("../sql/webhooks.sql")),
    ("cron", Some("pg_cron"), include_str!("../sql/cron.sql")),
    ("pgmq", Some("pgmq"), include_str!("../sql/queues.sql")),
    ("vault", Some("supabase_vault"), include_str!("../sql/vault.sql")),
];

/// Other extensions whose work this server does itself.
const ANSWERED: &[&str] = &["pg_graphql"];

/// What the server runs jobs as.
pub const CRON_ROLE: &str = "ferrumbase_cron";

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
        for role in [service_url.username(), "supabase_auth_admin", CRON_ROLE] {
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
    sqlx::raw_sql(REALTIME).execute(&mut *tx).await?;
    for (schema, extension, sql) in EXTENSIONS {
        // A database that can have the extension itself is better off with that, and somebody else's schema of the name
        // stays theirs.
        let place = Place::of(&mut tx, schema, extension).await?;
        if place.exists && !place.made {
            tracing::warn!(schema, "is there already, and left as it is");
        }
        let ours = place.made || !place.exists && !place.available;
        sqlx::raw_sql(if ours { sql } else { "" }).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

struct Place {
    exists: bool,
    /// By this server.
    made: bool,
    /// The extension that would fill it could be had, or is there.
    available: bool,
}

impl Place {
    async fn of(
        connection: &mut PgConnection,
        schema: &str,
        extension: Option<&str>,
    ) -> Result<Self, sqlx::Error> {
        let (exists, made, available) = sqlx::query_as(
            "select to_regnamespace($1) is not null,
               coalesce(obj_description(to_regnamespace($1), 'pg_namespace') like 'Made by Ferrumbase%', false),
               exists (select from pg_catalog.pg_available_extensions where name = $2)",
        )
        .bind(schema)
        .bind(extension)
        .fetch_one(connection)
        .await?;
        Ok(Self { exists, made, available })
    }
}

/// Extensions that migrations are not to create, since PostgreSQL does not have them and this server answers for them.
async fn missing(connection: &mut PgConnection) -> Result<Vec<&'static str>, sqlx::Error> {
    let there: Vec<String> = sqlx::query_scalar("select name from pg_available_extensions")
        .fetch_all(&mut *connection)
        .await?;
    let answered = ANSWERED.iter().copied();
    let mut missing: Vec<_> = answered.filter(|name| there.iter().all(|it| it != name)).collect();
    for (schema, extension, _) in EXTENSIONS {
        let place = Place::of(connection, schema, extension).await?;
        missing.extend(extension.filter(|_| place.made && !place.available));
    }
    Ok(missing)
}

/// A migration that ran.
#[derive(Debug, PartialEq, Eq)]
pub struct Applied {
    pub name: String,
    /// Extensions it was not to create, since PostgreSQL does not have them and this server answers for them.
    pub without: Vec<&'static str>,
}

/// Applies the `<version>_<name>.sql` files of `directory` that have not run, in order, each in its own transaction.
pub async fn migrate(admin_url: &str, directory: &Path) -> Result<Vec<Applied>, MigrateError> {
    migrate_with(&EncryptionKeys::default(), admin_url, directory).await
}

/// As [`migrate`], with what opens the vault for migrations that use it.
pub async fn migrate_with(
    keys: &EncryptionKeys,
    admin_url: &str,
    directory: &Path,
) -> Result<Vec<Applied>, MigrateError> {
    let mut files = migration_files(directory)
        .map_err(|source| MigrateError::Read { path: directory.to_owned(), source })?;
    files.sort();
    let mut connection = connect(admin_url).await?;
    let done: Vec<String> =
        sqlx::query_scalar("select version from supabase_migrations.schema_migrations")
            .fetch_all(&mut connection)
            .await?;
    let missing = missing(&mut connection).await?;
    let mut applied = vec![];
    for (version, name, path) in files {
        if done.contains(&version) {
            continue;
        }
        let sql =
            std::fs::read_to_string(&path).map_err(|source| MigrateError::Read { path, source })?;
        let file = format!("{version}_{name}");
        let (run, without) = without_extensions(&sql, &missing);
        apply(&mut connection, keys, &version, &name, &sql, &run)
            .await
            .map_err(|source| MigrateError::Migration { name: file.clone(), source })?;
        applied.push(Applied { name: file, without });
    }
    Ok(applied)
}

async fn connect(url: &str) -> Result<PgConnection, sqlx::Error> {
    db::options(url)?.connect().await
}

async fn apply(
    connection: &mut PgConnection,
    keys: &EncryptionKeys,
    version: &str,
    name: &str,
    sql: &str,
    run: &str,
) -> Result<(), sqlx::Error> {
    // What one migration sets for its session is not meant for the next, nor for the ledger.
    const FRESH: &str = r#"reset session authorization; reset role; reset all; set search_path = "$user", public, extensions"#;
    sqlx::raw_sql(FRESH).execute(&mut *connection).await?;
    db::open_vault(connection, &keys.for_vault()).await?;
    let mut tx = connection.begin().await?;
    sqlx::raw_sql(AssertSqlSafe(run.to_owned())).execute(&mut *tx).await?;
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

/// `sql` with the statements that create one of `missing` blanked out, and which they were.
fn without_extensions<'a>(sql: &str, missing: &[&'a str]) -> (String, Vec<&'a str>) {
    let (mut run, mut without) = (sql.to_owned(), vec![]);
    let mut start = 0;
    // The words the statement begins with, as many as it takes to tell.
    let mut words: Vec<&str> = vec![];
    let mut at = 0;
    while at < sql.len() {
        let rest = &sql[at..];
        let length = token(rest);
        let (word, ends) = (&rest[..length], rest.starts_with(';'));
        at += length;
        let blank = word.trim().is_empty() || word.starts_with("--") || word.starts_with("/*");
        if !blank && !ends && words.len() < 6 {
            words.push(word);
        }
        if !ends && at < sql.len() {
            continue;
        }
        let begins: Vec<_> = words.iter().map(|word| word.to_ascii_lowercase()).collect();
        let begins: Vec<_> = begins.iter().map(String::as_str).collect();
        let name = match begins[..] {
            ["create", "extension", "if", "not", "exists", name, ..] => name,
            ["create", "extension", name, ..] => name,
            _ => "",
        };
        if let Some(name) = missing.iter().find(|each| **each == name.trim_matches('"')) {
            // As long as it was, so that errors still point to the right place.
            let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
            let text: String = sql[start..at].bytes().map(|byte| blank(byte.into())).collect();
            run.replace_range(start..at, &text);
            without.push(*name);
        }
        words.clear();
        start = at;
    }
    (run, without)
}

/// How long the piece of SQL at the start of `sql` is: a word, a quoted text, a comment, white space or a sign.
fn token(sql: &str) -> usize {
    let first = sql.chars().next().unwrap_or_default();
    let past = |end: &str, from: usize| sql[from..].find(end).map(|at| from + at + end.len());
    let whole = sql.len();
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || !c.is_ascii();
    match first {
        '\'' | '"' => past(&first.to_string(), 1).unwrap_or(whole),
        '-' if sql.starts_with("--") => past("\n", 2).unwrap_or(whole),
        '/' if sql.starts_with("/*") => {
            // One may hold others.
            let (mut open, mut at) = (0, 0);
            while at < whole {
                let rest = &sql.as_bytes()[at..];
                match (rest.starts_with(b"/*"), rest.starts_with(b"*/")) {
                    (true, _) => (open, at) = (open + 1, at + 2),
                    (_, true) => (open, at) = (open - 1, at + 2),
                    _ => at += 1,
                }
                if open == 0 {
                    break;
                }
            }
            at
        }
        '$' => {
            let tag =
                sql[1..].find(|c: char| !is_word(c)).filter(|at| sql[1 + at..].starts_with('$'));
            let tag = tag.map(|at| &sql[..at + 2]);
            tag.map_or(1, |tag| past(tag, tag.len()).unwrap_or(whole))
        }
        // In `e'\''` the second quote is part of the text.
        'e' | 'E' if sql[1..].starts_with('\'') => {
            let mut escaped = false;
            let end = sql.bytes().enumerate().skip(2).find(|(_, byte)| {
                let ends = *byte == b'\'' && !escaped;
                escaped = *byte == b'\\' && !escaped;
                ends
            });
            end.map_or(whole, |(at, _)| at + 1)
        }
        _ if is_word(first) => sql.find(|c: char| !is_word(c) && c != '$').unwrap_or(whole),
        _ if first.is_whitespace() => sql.find(|c: char| !c.is_whitespace()).unwrap_or(whole),
        _ => first.len_utf8(),
    }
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
