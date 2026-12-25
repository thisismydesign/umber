//! Pooled connections, and transactions that run as the caller.

use std::time::Duration;

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{ConnectOptions, Connection, PgConnection, Postgres, Transaction};

/// The database role a request runs as, and the claims its policies read.
#[derive(Clone, Debug, PartialEq)]
pub struct Caller {
    pub role: String,
    pub claims: Value,
}

impl Caller {
    pub fn anon() -> Self {
        Self::of("anon")
    }

    /// Bypasses row security.
    pub fn service() -> Self {
        Self::of("service_role")
    }

    fn of(role: &str) -> Self {
        Self { role: role.into(), claims: json!({ "role": role }) }
    }

    /// The caller a verified token describes; one without a role is anonymous.
    pub fn from_claims(claims: Value) -> Self {
        let role = claims["role"].as_str().filter(|role| !role.is_empty());
        Self { role: role.unwrap_or("anon").into(), claims }
    }

    /// The signed-in user, when there is one.
    pub fn user_id(&self) -> Option<&str> {
        self.claims["sub"].as_str()
    }
}

/// How to reach the database `url` names. What the driver says of one it cannot read repeats part of it.
pub fn options(url: &str) -> Result<PgConnectOptions, sqlx::Error> {
    let options = url.parse::<PgConnectOptions>().map_err(|_| {
        let want = "want postgres://user:password@host:port/database, and only parameters PostgreSQL knows";
        sqlx::Error::Configuration(want.into())
    })?;
    Ok(options.disable_statement_logging())
}

/// People's functions run on a connection, and may leave a role, a path, types, locks or cursors that whoever comes
/// next would use.
///
/// Compiling a large statement takes longer than running it, and `statement_timeout` does not end it.
const FRESH: &str = "reset role; reset all; close all; unlisten *; discard temp; set jit = off;
    select pg_catalog.pg_advisory_unlock_all()";

/// Connects on first use, so the server starts while the database is still coming up.
pub fn pool(url: &str, max_connections: u32) -> Result<PgPool, sqlx::Error> {
    Ok(PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(60))
        // It was seen to work as it was given back, a moment ago when many come and go.
        .test_before_acquire(false)
        .before_acquire(|connection, metadata| {
            Box::pin(async move {
                if metadata.idle_for > Duration::from_secs(1) {
                    connection.ping().await?;
                }
                Ok(true)
            })
        })
        .after_connect(|connection, _| {
            Box::pin(async { sqlx::raw_sql(FRESH).execute(connection).await.map(drop) })
        })
        .after_release(|connection, _| {
            Box::pin(async { sqlx::raw_sql(FRESH).execute(connection).await.map(|_| true) })
        })
        .connect_lazy_with(options(url)?))
}

/// Everything set here is local to the transaction, so the connection goes back to the pool as it came.
pub async fn begin_as(
    pool: &PgPool,
    caller: &Caller,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    become_caller(&mut tx, caller).await?;
    Ok(tx)
}

pub async fn become_caller(tx: &mut PgConnection, caller: &Caller) -> Result<(), sqlx::Error> {
    sqlx::query(
        "select pg_catalog.set_config('role', $1, true),
           pg_catalog.set_config('request.jwt.claims', $2, true)",
    )
    .bind(&caller.role)
    .bind(caller.claims.to_string())
    .execute(tx)
    .await?;
    Ok(())
}
