//! The exposed schema as last read, and what keeps it current.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use postrust_core::config::RoleSettings;
use postrust_core::{AppConfig, SchemaCache};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub struct Schema {
    pub cache: SchemaCache,
    /// The tables as if none had a key. The engine has the database return the key of whatever it inserts, asked or
    /// not, which takes the right to read; PostgREST lets people write what they may not read.
    pub keyless: SchemaCache,
    /// The engine's settings, with what each database role brings of its own.
    pub config: AppConfig,
}

pub struct Schemas {
    current: watch::Receiver<Option<Arc<Schema>>>,
    watching: JoinHandle<()>,
}

impl Drop for Schemas {
    fn drop(&mut self) {
        self.watching.abort();
    }
}

/// Where the database says its schema changed; PostgREST listens to the same.
const CHANNEL: &str = "pgrst";
const RETRY: Duration = Duration::from_secs(1);
/// A migration sends a notice per statement; one reading answers them all.
const SETTLE: Duration = Duration::from_millis(50);

impl Schemas {
    pub fn watch(pool: PgPool, url: String, config: AppConfig) -> Self {
        let (newest, current) = watch::channel(None);
        let watching = tokio::spawn(async move {
            loop {
                if let Err(error) = follow(&pool, &url, &config, &newest).await {
                    tracing::warn!(%error, "cannot follow the schema; trying again");
                }
                tokio::time::sleep(RETRY).await;
            }
        });
        Self { current, watching }
    }

    /// The newest schema, waiting for the first one no longer than `patience`.
    pub async fn current(&self, patience: Duration) -> Option<Arc<Schema>> {
        let mut current = self.current.clone();
        let first = current.wait_for(Option::is_some);
        tokio::time::timeout(patience, first).await.ok()?.ok()?.clone()
    }
}

/// Listens before it reads, so no change falls in between. Returns when the connection is lost.
async fn follow(
    pool: &PgPool,
    url: &str,
    config: &AppConfig,
    newest: &watch::Sender<Option<Arc<Schema>>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut listener = PgListener::connect(url).await?;
    listener.listen(CHANNEL).await?;
    loop {
        newest.send_replace(Some(Arc::new(read(pool, config).await?)));
        if listener.try_recv().await?.is_none() {
            return Ok(());
        }
        tokio::time::sleep(SETTLE).await;
        while listener.next_buffered().is_some() {}
    }
}

async fn read(
    pool: &PgPool,
    config: &AppConfig,
) -> Result<Schema, Box<dyn std::error::Error + Send + Sync>> {
    let schemas = (&config.db_schemas, &config.db_extra_search_path);
    let mut cache = SchemaCache::load_with_search_path(pool, schemas.0, schemas.1).await?;
    // Only a trigger can call these, so they are not there to be called.
    cache.routines.retain(|_, overloads| {
        overloads.retain(|routine| routine.return_type.type_name() != Some("trigger"));
        !overloads.is_empty()
    });
    let mut config = config.clone();
    config.role_settings = timeouts(pool).await?;
    let mut keyless = SchemaCache { routines: HashMap::new(), ..cache.clone() };
    keyless.tables.values_mut().for_each(|table| table.pk_cols.clear());
    Ok(Schema { cache, keyless, config })
}

/// `set role` does not bring a role's own settings with it, so its time limit is applied by hand.
async fn timeouts(pool: &PgPool) -> Result<HashMap<String, RoleSettings>, sqlx::Error> {
    let settings: Vec<(String, String)> = sqlx::query_as(
        "select rolname::text, split_part(setting, '=', 2)
         from pg_catalog.pg_roles, unnest(rolconfig) setting
         where setting like 'statement_timeout=%' and pg_has_role(oid, 'MEMBER')",
    )
    .fetch_all(pool)
    .await?;
    let with_timeout = settings.into_iter().filter_map(|(role, timeout)| {
        let mut settings = RoleSettings::default();
        settings.statement_timeout = Some(milliseconds(&timeout)?);
        Some((role, settings))
    });
    Ok(with_timeout.collect())
}

/// PostgreSQL's spelling of a time: milliseconds unless it names a unit.
fn milliseconds(text: &str) -> Option<u64> {
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let scale = match &text[digits.len()..] {
        "" | "ms" => 1,
        "s" => 1000,
        "min" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    digits.trim().parse::<u64>().ok()?.checked_mul(scale)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_times_as_postgresql_writes_them() {
        for (text, expected) in [
            ("250", Some(250)),
            ("250ms", Some(250)),
            ("3s", Some(3000)),
            ("2min", Some(120_000)),
            ("1h", Some(3_600_000)),
            ("1d", Some(86_400_000)),
            ("5us", None),
            ("s", None),
        ] {
            assert_eq!(milliseconds(text), expected, "{text}");
        }
    }
}
