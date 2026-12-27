//! What PostgREST sets before a request does anything, for those that are not left to the engine.

use std::time::Duration;

use axum::http::{HeaderMap, Method, Uri};
use serde_json::Value;
use sqlx::{AssertSqlSafe, PgConnection};

use crate::db::POSTGREST_SETTINGS;

/// What functions and policies may read about the request.
pub struct Seen {
    method: String,
    path: String,
    headers: Value,
}

pub struct Prepared {
    /// The time the role has.
    pub limit: Option<Duration>,
    gate: Option<String>,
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

    /// Settles names on the exposed schemas, and applies the role's own settings, which `set role` does not bring.
    pub async fn prepare(
        &self,
        db: &mut PgConnection,
        schemas: &[String],
    ) -> Result<Prepared, sqlx::Error> {
        let sql = format!(
            "with role as materialized (
               select count(pg_catalog.set_config(name, substr(own, length(name) + 2), true))
               from pg_catalog.pg_roles, unnest(rolconfig) own
               join pg_catalog.pg_settings on name = split_part(own, '=', 1)
               where rolname = current_user and context = 'user'
             ), settled as materialized (
               select pg_catalog.set_config('search_path', $1, true), pg_catalog.set_config('request.method', $2, true),
                 pg_catalog.set_config('request.path', $3, true), pg_catalog.set_config('request.headers', $4, true)
               from role
             )
             select (extract(epoch from current_setting('statement_timeout')::interval) * 1000)::bigint,
               (select value from ({POSTGREST_SETTINGS}) it where name = 'db_pre_request')
             from settled"
        );
        let (milliseconds, gate): (i64, Option<String>) = sqlx::query_as(AssertSqlSafe(sql))
            .bind(search_path(schemas))
            .bind(&self.method)
            .bind(&self.path)
            .bind(self.headers.to_string())
            .fetch_one(db)
            .await?;
        let limit = u64::try_from(milliseconds).ok().filter(|limit| *limit > 0);
        Ok(Prepared { limit: limit.map(Duration::from_millis), gate })
    }
}

impl Prepared {
    /// Calls what a database has asked before each request, and whose errors refuse it.
    pub async fn ask_gate(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        if let Some(gate) = &self.gate {
            let gate = gate.split('.').map(quoted).collect::<Vec<_>>().join(".");
            sqlx::query(AssertSqlSafe(format!("select {gate}()"))).execute(db).await?;
        }
        Ok(())
    }
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn search_path(schemas: &[String]) -> String {
    let names = schemas.iter().map(String::as_str).chain(["extensions"]);
    names.map(quoted).collect::<Vec<_>>().join(", ")
}
