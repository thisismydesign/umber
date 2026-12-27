//! Pooled connections, and transactions that run as the caller.

use std::sync::Arc;
use std::time::Duration;

use crate::auth::EncryptionKeys;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, PgConnection, Postgres, Row, Transaction};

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

/// Gives a connection what opens the vault, if this server made the vault there. What is copied into a table is in no
/// log, unlike statements, their values and a connection's options, which a pooler may write down as well. In binary, so
/// that an error does not repeat it either. Whatever keeps the vault shut keeps nothing else from working.
///
/// Not within a transaction.
pub async fn open_vault(connection: &mut PgConnection, keys: &str) -> Result<(), sqlx::Error> {
    const TAKES_KEYS: &str = "select exists (
        select from pg_catalog.pg_class it join pg_catalog.pg_namespace there on there.oid = relnamespace
        where nspname = 'vault' and relname = '_keys' and has_schema_privilege(there.oid, 'usage')
          and has_table_privilege(it.oid, 'insert') and not pg_is_in_recovery()
      )";
    if keys.is_empty() || !sqlx::query_scalar(TAKES_KEYS).fetch_one(&mut *connection).await? {
        return Ok(());
    }
    let length = i32::try_from(keys.len()).unwrap_or_default().to_be_bytes();
    // A signature, neither flags nor an extension, and one row of one value.
    let row =
        [&b"PGCOPY\n\xff\r\n\0\0\0\0\0\0\0\0\0\0\x01"[..], &length, keys.as_bytes(), b"\xff\xff"];
    let given = async {
        // The database may have become read-only otherwise, as when its disk is full.
        let mut tx = connection.begin_with("begin read write").await?;
        let mut copy = tx.copy_in_raw("copy vault._keys from stdin (format binary)").await?;
        copy.send(row.concat()).await?;
        copy.finish().await?;
        tx.commit().await
    };
    match given.await {
        Err(error @ sqlx::Error::Database(_)) => {
            tracing::warn!(%error, "the vault stays shut to a connection");
            Ok(())
        }
        given => given,
    }
}

/// To log in by itself, with what opens the vault.
#[derive(Clone)]
pub struct Login {
    pub options: PgConnectOptions,
    pub vault_keys: String,
}

impl Login {
    pub async fn connect(&self) -> Result<PgConnection, sqlx::Error> {
        let mut connection = self.options.connect().await?;
        open_vault(&mut connection, &self.vault_keys).await?;
        Ok(connection)
    }
}

/// People's functions run on a connection, and may leave a role, a path, types, locks or cursors that whoever comes
/// next would use.
///
/// Compiling a large statement takes longer than running it, and `statement_timeout` does not end it.
async fn refresh(connection: &mut PgConnection, vault_keys: &str) -> Result<(), sqlx::Error> {
    const RESET: &str = "reset all";
    // To give them anew each time would take longer.
    const RESET_BUT_KEYS: &str = "do $$
        declare
          keys pg_catalog.text := pg_catalog.current_setting('ferrumbase.vault_keys', true);
        begin
          reset all;
          keys := pg_catalog.set_config('ferrumbase.vault_keys', keys, false);
        end $$";
    let reset = if vault_keys.is_empty() { RESET } else { RESET_BUT_KEYS };
    let fresh = format!(
        "reset role; {reset}; close all; unlisten *; discard temp; set jit = off;
         select coalesce(current_setting('ferrumbase.vault_keys', true), '') from pg_advisory_unlock_all()"
    );
    let kept = sqlx::raw_sql(AssertSqlSafe(fresh)).fetch_one(&mut *connection).await?;
    if kept.try_get::<String, _>(0)? != vault_keys {
        open_vault(connection, vault_keys).await?;
    }
    Ok(())
}

/// Connects on first use, so the server starts while the database is still coming up.
pub fn pool(url: &str, max_connections: u32, keys: &EncryptionKeys) -> Result<PgPool, sqlx::Error> {
    let options = options(url)?;
    let keys: [Arc<str>; 2] = std::array::from_fn(|_| keys.for_vault().into());
    let [first, again] = keys;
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
        .after_connect(move |connection, _| {
            let keys = first.clone();
            Box::pin(async move { refresh(connection, &keys).await })
        })
        .after_release(move |connection, _| {
            let keys = again.clone();
            Box::pin(async move { refresh(connection, &keys).await.map(|()| true) })
        })
        .connect_lazy_with(options))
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

/// `pgrst.…` of the role that logs in, which is how a database tells PostgREST about itself. What is set for this
/// database alone wins.
pub const POSTGREST_SETTINGS: &str = "
    select distinct on (name) name, value
    from pg_catalog.pg_db_role_setting, unnest(setconfig) setting,
      lateral (select substr(split_part(setting, '=', 1), 7) as name, substr(setting, strpos(setting, '=') + 1) as value) named
    where setrole = pg_catalog.to_regrole(quote_ident(session_user)) and starts_with(setting, 'pgrst.')
      and setdatabase in (0, (select oid from pg_catalog.pg_database where datname = current_database()))
    order by name, setdatabase desc";

pub async fn postgrest_settings(pool: &PgPool) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as(POSTGREST_SETTINGS).fetch_all(pool).await
}
