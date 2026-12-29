//! SQL as it came, and its rows as node-postgres would give them.

use std::fmt::Write;

use futures_util::TryStreamExt;
use serde_json::Number;
use sqlx::postgres::{PgDatabaseError, PgErrorPosition, PgRow};
use sqlx::{Column, Connection, Either, Row, ValueRef};
use tokio::sync::oneshot;

use super::*;

/// Bytes of an answer, which is held in memory whole.
const MAX_ANSWER: usize = 32_000_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    statement_timeout_secs: Option<u32>,
    query_timeout_secs: Option<u32>,
}

#[derive(Deserialize)]
pub struct Sql {
    #[serde(default)]
    query: String,
    #[serde(default)]
    parameters: Vec<Value>,
}

pub async fn run(
    asker: Asker,
    limits: Result<Query<Limits>, QueryRejection>,
    body: Result<axum::Json<Sql>, JsonRejection>,
) -> Answer {
    let login = asker.meta.login()?;
    let (Query(limits), axum::Json(sql)) = (limits?, body?);
    if sql.query.is_empty() {
        return Err(Refusal(StatusCode::INTERNAL_SERVER_ERROR, "query not found".into()));
    }
    let limit = limits.statement_timeout_secs.or(limits.query_timeout_secs);
    let (login, sql) = (login.clone(), Arc::new(sql));
    // On its own, so that the connection counts until PostgreSQL is done, also when whoever asked has left.
    let (here, left) = oneshot::channel();
    let work = tokio::spawn(answer(login, sql.clone(), asker.name.clone(), limit, left)).await;
    drop(here);
    let answer = work.map_err(|error| sqlx::Error::Io(std::io::Error::other(error)))?;
    match answer {
        Ok(answer) => Ok(written(answer)),
        Err(Failure::TooLong(size)) => {
            let message = format!(
                "Query result size ({size} bytes) exceeded the configured limit ({MAX_ANSWER} bytes)"
            );
            let body = json!({
                "error": message, "message": message, "code": "RESULT_SIZE_EXCEEDED",
                "resultSize": size, "maxResultSize": MAX_ANSWER,
            });
            Ok((StatusCode::BAD_REQUEST, axum::Json(body)).into_response())
        }
        // What comes instead of rows then is not what the driver waits for.
        Err(Failure::Database(sqlx::Error::Protocol(_))) => {
            Err(Refusal::unsupported("copy to or from the client"))
        }
        Err(Failure::Database(error)) => {
            let status = match error.as_database_error().and_then(|error| error.code()).as_deref() {
                Some("57014") if limits.statement_timeout_secs.is_none() => {
                    let message = "Query read timeout";
                    let body = json!({ "error": message, "message": message });
                    return Ok((StatusCode::REQUEST_TIMEOUT, axum::Json(body)).into_response());
                }
                _ => StatusCode::BAD_REQUEST,
            };
            match error.as_database_error().and_then(|error| error.try_downcast_ref()) {
                Some(error) => Ok((status, axum::Json(described(error, &sql))).into_response()),
                None => Err(error.into()),
            }
        }
    }
}

const PREPARE: &str = "prepare asked as ";

/// `left` ends when whoever asked does.
async fn answer(
    login: PgPool,
    sql: Arc<Sql>,
    name: Option<String>,
    limit: Option<u32>,
    left: oneshot::Receiver<()>,
) -> Result<String, Failure> {
    let mut db = login.acquire().await?;
    // What the SQL sets for its session goes with it.
    db.close_on_drop();
    let limit = limit.map(|seconds| format!("{seconds}s"));
    let session: i32 = sqlx::query_scalar(
        "select pg_backend_pid() from set_config('statement_timeout', coalesce($1, current_setting('statement_timeout')), false) limited,
           set_config('application_name', coalesce($2, current_setting('application_name')), false) named",
    )
    .bind(limit)
    .bind(name)
    .fetch_one(&mut *db)
    .await?;
    let text = if sql.parameters.is_empty() { sql.query.clone() } else { prepared(&sql) };
    let mut rows = std::pin::pin!(rows(&mut db, text));
    tokio::select! {
        answer = &mut rows => return answer,
        _ = left => {}
    }
    // It may have no limit of its own, and the places are few. This one is not free before the query is over.
    tokio::select! {
        answer = &mut rows => return answer,
        () = end(&login, session) => {}
    }
    rows.await
}

/// Ends a session, however long it takes to get a connection for that.
async fn end(login: &PgPool, session: i32) {
    loop {
        let ended = async {
            let mut other = PgConnection::connect_with(&login.connect_options()).await?;
            let end = sqlx::query("select pg_terminate_backend($1)");
            end.bind(session).execute(&mut other).await
        };
        let Err(error) = ended.await else { return };
        tracing::warn!(%error, "a query nobody waits for is still running");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Values go in as text, for PostgreSQL to take as whatever type they stand for.
fn prepared(sql: &Sql) -> String {
    let values: Vec<_> = sql
        .parameters
        .iter()
        .map(|value| match text(value) {
            Some(text) => format!("e'{}'", text.replace('\\', "\\\\").replace('\'', "\\'")),
            None => "null".into(),
        })
        .collect();
    format!("{PREPARE}{}\n;execute asked ({})", sql.query, values.join(", "))
}

/// A value as node-postgres sends it.
fn text(value: &Value) -> Option<String> {
    Some(match value {
        Value::Null => return None,
        Value::String(text) => text.clone(),
        Value::Array(items) => {
            let items = items.iter().map(|item| match (item, text(item)) {
                (_, None) => "NULL".into(),
                (Value::Array(_), Some(list)) => list,
                (_, Some(text)) => {
                    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
                }
            });
            format!("{{{}}}", items.collect::<Vec<_>>().join(","))
        }
        other => other.to_string(),
    })
}

enum Failure {
    Database(sqlx::Error),
    TooLong(usize),
}

impl From<sqlx::Error> for Failure {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// Rows of the last statement that had any.
async fn rows(db: &mut PgConnection, sql: String) -> Result<String, Failure> {
    let mut results = sqlx::raw_sql(AssertSqlSafe(sql)).fetch_many(db);
    let (mut answer, mut next) = (String::from("["), String::from("["));
    while let Some(result) = results.try_next().await? {
        match result {
            Either::Right(row) => {
                if next.len() > 1 {
                    next.push(',');
                }
                write_row(&mut next, &row)?;
            }
            Either::Left(_) if next.len() > 1 => {
                answer = std::mem::replace(&mut next, "[".into());
            }
            Either::Left(_) => {}
        }
    }
    answer.push(']');
    Ok(answer)
}

/// Of two columns with one name, whoever reads it takes the latter, as node-postgres does.
fn write_row(out: &mut String, row: &PgRow) -> Result<(), Failure> {
    for (at, column) in row.columns().iter().enumerate() {
        out.push(if at == 0 { '{' } else { ',' });
        write_text(out, column.name());
        out.push(':');
        let raw = row.try_get_raw(at)?;
        if raw.is_null() {
            out.push_str("null");
        } else {
            let type_ = column.type_info().oid().map_or(0, |oid| oid.0);
            let text = raw.as_str().map_err(sqlx::Error::Decode)?;
            // No value is shorter in JSON.
            if out.len() + text.len() / 2 > MAX_ANSWER {
                return Err(Failure::TooLong(out.len() + text.len()));
            }
            write_value(out, type_, text)?;
        }
    }
    out.push_str(if row.columns().is_empty() { "{}" } else { "}" });
    Ok(())
}

fn write_text(out: &mut String, text: &str) {
    out.push_str(&Value::from(text).to_string());
}

/// What a value of the type with this number is in JavaScript, and then in JSON. Types not listed are text.
fn write_value(out: &mut String, type_: u32, text: &str) -> Result<(), Failure> {
    match type_ {
        16 => out.push_str(if text == "t" { "true" } else { "false" }),
        17 => {
            out.push_str("{\"type\":\"Buffer\",\"data\":[");
            let digits = text.trim_start_matches("\\x").as_bytes();
            let hex = |digit: &u8| char::from(*digit).to_digit(16).unwrap_or_default();
            for (at, pair) in digits.chunks(2).enumerate() {
                let comma = if at > 0 { "," } else { "" };
                let _ =
                    write!(out, "{comma}{}", pair.iter().fold(0, |sum, each| sum * 16 + hex(each)));
            }
            out.push_str("]}");
        }
        // One that JavaScript would round stays text.
        20 => match text.parse::<i64>() {
            Ok(number) if number.unsigned_abs() < 1 << 53 => out.push_str(text),
            _ => write_text(out, text),
        },
        21 | 23 | 26 | 114 | 3802 => out.push_str(text),
        700 | 701 => {
            let number = text.parse().ok().and_then(Number::from_f64);
            let _ = write!(out, "{}", number.map_or(Value::Null, Value::from));
        }
        1000 => write_list(out, text, 16)?,
        1001 => write_list(out, text, 17)?,
        1005 | 1007 | 1028 => write_list(out, text, 23)?,
        1021 | 1022 | 1231 => write_list(out, text, 701)?,
        199 | 3807 => write_list(out, text, 114)?,
        // `text[]` and others whose items are text.
        651
        | 791
        | 1008
        | 1009
        | 1014..=1016
        | 1040
        | 1041
        | 1115
        | 1182
        | 1183
        | 1185
        | 1270
        | 2951
        | 3907 => write_list(out, text, 25)?,
        _ => write_text(out, text),
    }
    match out.len() {
        length if length > MAX_ANSWER => Err(Failure::TooLong(length)),
        _ => Ok(()),
    }
}

/// An array as PostgreSQL writes it, of items of a type.
fn write_list(out: &mut String, text: &str, type_: u32) -> Result<(), Failure> {
    // Bounds come first where they do not start at one.
    let text =
        text.strip_prefix('[').and_then(|rest| rest.split_once('=')).map_or(text, |(_, list)| list);
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '{' => out.push('['),
            '}' => out.push(']'),
            ',' => out.push(','),
            '"' => {
                let mut item = String::new();
                while let Some(character) = characters.next().filter(|each| *each != '"') {
                    let escaped = character == '\\';
                    item.push(if escaped {
                        characters.next().unwrap_or_default()
                    } else {
                        character
                    });
                }
                write_value(out, type_, &item)?;
            }
            first => {
                let mut item = String::from(first);
                while let Some(more) = characters.next_if(|each| !matches!(each, ',' | '}')) {
                    item.push(more);
                }
                match &*item {
                    "NULL" => out.push_str("null"),
                    item => write_value(out, type_, item)?,
                }
            }
        }
    }
    Ok(())
}

/// As psql would show it, and its parts.
fn described(error: &PgDatabaseError, sql: &Sql) -> Value {
    let severity = format!("{:?}", error.severity()).to_uppercase();
    let mut shown = format!("{severity}:  {}: {}\n", error.code(), error.message());
    let before = if sql.parameters.is_empty() { 0 } else { PREPARE.len() };
    let position = match error.position() {
        Some(PgErrorPosition::Original(position)) => position.checked_sub(before),
        _ => None,
    };
    // Past the end is where the parameters are.
    let position = position.filter(|position| *position <= sql.query.chars().count() + 1);
    if let Some(position) = position {
        let mut left = position - 1;
        for (number, line) in sql.query.split('\n').enumerate() {
            let length = line.chars().count();
            if left <= length {
                let label = format!("LINE {}: ", number + 1);
                let indent = " ".repeat(label.len() + left);
                shown.push_str(&format!("{label}{line}\n{indent}^\n"));
                break;
            }
            left -= length + 1;
        }
    }
    let inner = match error.position() {
        Some(PgErrorPosition::Internal { query, .. }) => Some(query),
        _ => None,
    };
    for (label, text) in [
        ("DETAIL", error.detail()),
        ("HINT", error.hint()),
        ("QUERY", inner),
        ("CONTEXT", error.r#where()),
    ] {
        if let Some(text) = text {
            shown.push_str(&format!("{label}:  {text}\n"));
        }
    }
    let mut described = json!({
        "error": shown, "formattedError": shown, "message": error.message(), "name": "error",
        "severity": severity, "code": error.code(),
    });
    for (name, text) in [
        ("detail", error.detail()),
        ("hint", error.hint()),
        ("internalQuery", inner),
        ("where", error.r#where()),
        ("schema", error.schema()),
        ("table", error.table()),
        ("column", error.column()),
        ("dataType", error.data_type()),
        ("constraint", error.constraint()),
        ("file", error.file()),
        ("routine", error.routine()),
    ] {
        if let Some(text) = text {
            described[name] = text.into();
        }
    }
    for (name, number) in [("position", position), ("line", error.line())] {
        if let Some(number) = number {
            described[name] = number.to_string().into();
        }
    }
    described
}
