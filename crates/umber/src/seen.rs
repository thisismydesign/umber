//! What PostgREST sets before a request does anything, for those that are not left to the engine.

use std::time::Duration;

use axum::http::{HeaderMap, Method, Uri};
use serde_json::Value;
use sqlx::{AssertSqlSafe, PgConnection};

use crate::db::{Caller, POSTGREST_SETTINGS};

/// What functions and policies may read about the request.
pub struct Seen {
    method: String,
    path: String,
    headers: Value,
}

/// What the database has set for a role's requests. Finding it takes longer than a small request.
pub struct Preset {
    /// The role's own settings, which `set role` does not bring.
    settings: Vec<(String, String)>,
    /// Calls what is to run before each request, and whose errors refuse it.
    gate: Option<String>,
}

impl Preset {
    pub async fn read(db: &mut PgConnection, role: &str) -> Result<Self, sqlx::Error> {
        let settings = sqlx::query_as(
            "select name, substr(own, length(name) + 2)
             from pg_catalog.pg_roles, unnest(rolconfig) own
             join pg_catalog.pg_settings on name = split_part(own, '=', 1)
             where rolname = $1 and context = 'user'",
        );
        let settings = settings.bind(role).fetch_all(&mut *db).await?;
        let gate =
            format!("select value from ({POSTGREST_SETTINGS}) it where name = 'db_pre_request'");
        let gate: Option<String> =
            sqlx::query_scalar(AssertSqlSafe(gate)).fetch_optional(db).await?;
        let gate = gate.map(|gate| {
            format!("select {}()", gate.split('.').map(quoted).collect::<Vec<_>>().join("."))
        });
        Ok(Self { settings, gate })
    }

    pub async fn ask_gate(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        if let Some(gate) = &self.gate {
            sqlx::query(AssertSqlSafe(gate.clone())).execute(db).await?;
        }
        Ok(())
    }
}

impl Seen {
    pub fn new(method: &Method, uri: &Uri, headers: &HeaderMap) -> Self {
        let headers = headers.iter().filter_map(|(name, value)| {
            Some((name.as_str().to_owned(), Value::from(value.to_str().ok()?)))
        });
        Self {
            method: method.to_string(),
            path: uri.path().into(),
            headers: Value::Object(headers.collect()),
        }
    }

    /// Whether it was asked in a way that changes nothing.
    pub fn is_reading(&self) -> bool {
        ["GET", "HEAD"].contains(&&*self.method)
    }

    /// Makes the transaction the caller's, with names settled on the exposed schemas, and says what time it has. One
    /// statement, since each is a wait for the database.
    pub async fn prepare(
        &self,
        db: &mut PgConnection,
        caller: &Caller,
        schemas: &[String],
        preset: &Preset,
    ) -> Result<Option<Duration>, sqlx::Error> {
        let (claims, headers) = (caller.claims.to_string(), self.headers.to_string());
        let path = search_path(schemas);
        let own = preset.settings.iter().map(|(name, value)| (&**name, &**value));
        let (names, values): (Vec<&str>, Vec<&str>) = [("role", &*caller.role)]
            .into_iter()
            .chain(own)
            .chain([
                ("search_path", &*path),
                ("request.jwt.claims", &claims),
                ("request.method", &self.method),
                ("request.path", &self.path),
                ("request.headers", &headers),
            ])
            .unzip();
        let milliseconds: i64 = sqlx::query_scalar(
            "with settled as materialized (
               select count(pg_catalog.set_config(name, value, true)) from unnest($1::text[], $2::text[]) it (name, value)
             )
             select (extract(epoch from current_setting('statement_timeout')::interval) * 1000)::bigint from settled",
        )
        .bind(names)
        .bind(values)
        .fetch_one(db)
        .await?;
        Ok(u64::try_from(milliseconds).ok().filter(|limit| *limit > 0).map(Duration::from_millis))
    }
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn search_path(schemas: &[String]) -> String {
    let names = schemas.iter().map(String::as_str).chain(["extensions"]);
    names.map(quoted).collect::<Vec<_>>().join(", ")
}
