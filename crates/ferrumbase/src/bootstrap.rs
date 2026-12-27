//! Turns an ordinary PostgreSQL database into one Supabase clients and migrations expect.

use std::ops::Range;
use std::path::{Path, PathBuf};

use futures_util::TryStreamExt;
use sqlx::postgres::{PgDatabaseError, PgErrorPosition};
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

/// Other extensions whose work this server does itself, or what it makes in their place.
const ANSWERED: &[&str] = &["pg_graphql", "pgjwt"];

/// Those that hold nothing and answer nobody, so that it makes no difference whether they are dropped.
const IDLE: [&str; 2] = ["pg_net", "pgjwt"];

const PGJWT: &str = include_str!("../sql/pgjwt.sql");

/// What the server runs jobs as.
pub const CRON_ROLE: &str = "ferrumbase_cron";

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error("database: {}", told(.0))]
    Database(#[from] sqlx::Error),
    #[error("{}: {source}", path.display())]
    Read { path: PathBuf, source: std::io::Error },
    #[error("migration {name}{}: {}", line.map(|line| format!(", line {line}")).unwrap_or_default(), told(source))]
    Migration { name: String, line: Option<usize>, source: sqlx::Error },
    #[error(
        "migration {name}, line {line}: dropping {extension} is not supported by Ferrumbase, which does its work{}",
        match *extension {
            "pg_graphql" => "",
            "pg_cron" => "; `drop schema cron cascade` takes its jobs away",
            "pgmq" => "; `drop schema pgmq cascade` takes its queues away",
            _ => "; `drop schema vault cascade` takes its secrets away",
        }
    )]
    Drop { name: String, line: usize, extension: &'static str },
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
    let pgjwt = missing(&mut tx).await?.contains(&"pgjwt");
    sqlx::raw_sql(if pgjwt { PGJWT } else { "" }).execute(&mut *tx).await?;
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
    /// Extensions it was not to create or drop, since PostgreSQL does not have them and this server answers for them.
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
        let (run, without) = without_extensions(&sql, &missing).map_err(|(at, extension)| {
            let line = sql[..at].matches('\n').count() + 1;
            MigrateError::Drop { name: file.clone(), line, extension }
        })?;
        let mut done = 0;
        apply(&mut connection, keys, [&version, &name, &sql], &run, &mut done).await.map_err(
            |source| MigrateError::Migration {
                name: file.clone(),
                line: line(&run, done, &source),
                source,
            },
        )?;
        applied.push(Applied { name: file, without });
    }
    Ok(applied)
}

async fn connect(url: &str) -> Result<PgConnection, sqlx::Error> {
    db::options(url)?.connect().await
}

/// Counts the statements that went well in `done`.
async fn apply(
    connection: &mut PgConnection,
    keys: &EncryptionKeys,
    [version, name, sql]: [&str; 3],
    run: &str,
    done: &mut usize,
) -> Result<(), sqlx::Error> {
    // What one migration sets for its session is not meant for the next, nor for the ledger.
    const FRESH: &str = r#"reset session authorization; reset role; reset all; set search_path = "$user", public, extensions"#;
    sqlx::raw_sql(FRESH).execute(&mut *connection).await?;
    db::open_vault(connection, &keys.for_vault()).await?;
    let mut tx = connection.begin().await?;
    let mut results = sqlx::raw_sql(AssertSqlSafe(run.to_owned())).fetch_many(&mut *tx);
    while let Some(result) = results.try_next().await? {
        *done += usize::from(result.is_left());
    }
    drop(results);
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

struct Statement<'a> {
    /// From the first word to the semicolon.
    at: Range<usize>,
    /// The first of them, as many as it takes to tell what it is.
    words: Vec<&'a str>,
    /// The text of a `do`.
    code: Option<Range<usize>>,
}

/// What `sql` consists of; within a `do`, where `code` is set, statements also begin after `then` and the like.
fn statements(sql: &str, code: bool) -> Vec<Statement<'_>> {
    let mut statements = vec![];
    let (mut start, mut at) = (None, 0);
    let (mut words, mut text, mut last) = (vec![], None, String::new());
    // How deep in a function's body that is not in quotes, or in parentheses. Both have semicolons of their own.
    let (mut depth, mut parentheses) = (0, 0_usize);
    while at < sql.len() {
        let rest = &sql[at..];
        let length = token(rest);
        let word = &rest[..length];
        let from = at;
        at += length;
        let blank = word.trim().is_empty() || word.starts_with("--") || word.starts_with("/*");
        let ends = word == ";" && depth == 0 && parentheses == 0;
        if !blank && !(ends && start.is_none()) {
            start.get_or_insert(from);
        }
        if !blank && !ends {
            let word_ = word.to_ascii_lowercase();
            depth = match &*word_ {
                // A name.
                _ if last == "." => depth,
                "atomic" if last == "begin" => 1,
                "case" if depth > 0 => depth + 1,
                "end" if depth > 0 => depth - 1,
                _ => depth,
            };
            match word {
                "(" => parentheses += 1,
                ")" => parentheses = parentheses.saturating_sub(1),
                _ if words.first().is_some_and(is("do")) => {
                    text = text.or(quoted(word).map(|it| from + it.start..from + it.end));
                }
                _ => {}
            }
            if words.len() < 24 {
                words.push(word);
            }
            last = word_;
        }
        let opens = code && ["begin", "then", "else", "loop", "declare"].contains(&&*last);
        if let Some(first) = start.filter(|_| ends || at == sql.len() || opens && !blank) {
            let words = std::mem::take(&mut words);
            statements.push(Statement { at: first..at, words, code: text.take() });
            start = None;
        }
    }
    statements
}

/// Where in `$a$ … $a$` the text is.
fn quoted(word: &str) -> Option<Range<usize>> {
    let tag = &word[..word.strip_prefix('$')?.find('$')? + 2];
    let text = word[tag.len()..].strip_suffix(tag)?;
    Some(tag.len()..tag.len() + text.len())
}

fn is(wanted: &str) -> impl Fn(&&str) -> bool {
    move |word| word.eq_ignore_ascii_case(wanted)
}

/// `sql` without the statements about extensions in `missing`, and which those are; or where one is dropped that
/// would go on working.
fn without_extensions<'a>(
    sql: &str,
    missing: &[&'a str],
) -> Result<(String, Vec<&'a str>), (usize, &'a str)> {
    let (mut run, mut without) = (sql.to_owned(), vec![]);
    let mut todo: Vec<_> =
        statements(sql, false).into_iter().map(|statement| (0, statement)).rev().collect();
    while let Some((offset, Statement { at, words, code })) = todo.pop() {
        if let Some(code) = code {
            let within = statements(&sql[code.clone()], true).into_iter();
            todo.extend(within.map(|statement| (code.start, statement)).rev());
        }
        let words: Vec<_> = words.iter().map(|word| word.to_ascii_lowercase()).collect();
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        let name = match words[..] {
            ["create", "extension", "if", "not", "exists", name, ..]
            | ["create" | "alter", "extension", name, ..]
            | ["comment", "on", "extension", name, ..] => name,
            // PostgreSQL passes over them, and may have to drop others.
            ["drop", "extension", "if", "exists", ref names @ ..] => {
                for name in missing {
                    if !names.iter().any(|each| each.trim_matches('"') == *name) {
                        continue;
                    }
                    if !IDLE.contains(name) {
                        return Err((at.start + offset, name));
                    }
                    if !without.contains(name) {
                        without.push(*name);
                    }
                }
                continue;
            }
            _ => continue,
        };
        if let Some(name) = missing.iter().find(|each| **each == name.trim_matches('"')) {
            // As long as it was, so that errors still point to the right place.
            let at = at.start + offset..at.end + offset;
            let blank = |byte| if byte == b'\n' { '\n' } else { ' ' };
            let text: String = sql[at.clone()].bytes().map(blank).collect();
            run.replace_range(at, &text);
            if !without.contains(name) {
                without.push(*name);
            }
        }
    }
    Ok((run, without))
}

/// Where in `sql` PostgreSQL stopped, having done as many of its statements.
fn line(sql: &str, done: usize, error: &sqlx::Error) -> Option<usize> {
    let error = error.as_database_error()?.try_downcast_ref::<PgDatabaseError>()?;
    let before = match error.position() {
        Some(PgErrorPosition::Original(position)) => {
            sql.char_indices().nth(position.saturating_sub(1)).map(|(at, _)| at)
        }
        _ => statements(sql, false).get(done).map(|statement| statement.at.start),
    };
    Some(sql[..before?].matches('\n').count() + 1)
}

/// In PostgreSQL's words, once, and with what else it has to say.
fn told(error: &sqlx::Error) -> String {
    let database = error.as_database_error();
    let Some(error) = database.and_then(|error| error.try_downcast_ref::<PgDatabaseError>()) else {
        return error.to_string();
    };
    let mut told = error.message().to_owned();
    for (name, more) in [("DETAIL", error.detail()), ("HINT", error.hint())] {
        told += &more.map(|more| format!("\n{name}: {more}")).unwrap_or_default();
    }
    if error.code() == "0A000" && error.message().starts_with("extension ") {
        told += "\ndocs/deploy.md#extensions says what goes without, and how to get what does not";
    }
    told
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

/// Version, name and path of each migration. Other files are left out, in the CLI's words.
fn migration_files(directory: &Path) -> std::io::Result<Vec<(String, String, PathBuf)>> {
    let mut files = vec![];
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        let parts = file
            .strip_suffix(".sql")
            .and_then(|stem| stem.split_once('_'))
            .filter(|(version, _)| {
                !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
            })
            .map(|(version, name)| (version.to_owned(), name.to_owned()));
        if let Some((version, name)) = parts {
            files.push((version, name, path));
        } else {
            tracing::warn!("Skipping migration {file}: not named <timestamp>_name.sql");
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_whatever_is_written() {
        // Pieces that begin something, end it, or are longer than a byte, in any order.
        const PIECES: [&str; 24] = [
            "do ",
            "$$",
            "$a$",
            "$é$",
            "€",
            "é",
            "😀",
            "'",
            "\"",
            "e'",
            "\\",
            "--",
            "\n",
            "/*",
            "*/",
            ";",
            "(",
            ")",
            "begin atomic ",
            " end",
            " case ",
            ".",
            "create extension pg_cron",
            "$",
        ];
        let mut seed = 1_u64;
        for _ in 0..200_000 {
            let mut sql = String::new();
            for _ in 0..seed % 9 {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                sql += PIECES[(seed >> 33) as usize % PIECES.len()];
            }
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407)
                >> 1;
            let (run, _) = without_extensions(&sql, &["pg_cron"]).unwrap();
            assert_eq!(run.len(), sql.len(), "{sql}");
        }
    }

    #[test]
    fn tells_statements_apart() {
        for (sql, wanted) in [
            ("a; b;; c", vec!["a;", "b;", "c"]),
            (
                "create rule r as on insert to t do also (a; b); c",
                vec!["create rule r as on insert to t do also (a; b);", "c"],
            ),
            (
                "create function f() begin atomic select e.end from e; select case when 1 then 2 end; end; c",
                vec![
                    "create function f() begin atomic select e.end from e; select case when 1 then 2 end; end;",
                    "c",
                ],
            ),
            ("select ')'; b) ; c", vec!["select ')';", "b) ;", "c"]),
            ("do $$ begin €", vec!["do $$ begin €"]),
        ] {
            let found: Vec<_> = statements(sql, false).into_iter().map(|it| &sql[it.at]).collect();
            assert_eq!(found, wanted);
        }
        assert_eq!(quoted("$a$ é $$ $a$"), Some(3..10));
        assert_eq!(
            [quoted("$$"), quoted("$$ begin €"), quoted("$a$ $"), quoted("$1")],
            [None, None, None, None]
        );
    }
}
