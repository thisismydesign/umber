//! The exposed schema as last read, and what keeps it current.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use axum::http::Uri;
use postrust_core::config::{OpenApiMode, RoleSettings};
use postrust_core::{AppConfig, IsolationLevel, SchemaCache};
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::{Notify, watch};
use tokio_util::task::AbortOnDropHandle;

use crate::db;

pub struct Schema {
    pub cache: SchemaCache,
    /// The engine's settings, with what each database role brings of its own.
    pub config: AppConfig,
    /// What the database asks for that is not to be had.
    pub refused: Option<String>,
}

pub struct Schemas {
    current: watch::Receiver<Option<Arc<Schema>>>,
    _watching: AbortOnDropHandle<()>,
}

const RETRY: Duration = Duration::from_secs(1);
/// A migration sends a notice per statement; one reading answers them all.
const SETTLE: Duration = Duration::from_millis(50);

impl Schemas {
    /// Reads the schema whenever `changed` says so, and until it could.
    pub fn watch(pool: PgPool, changed: Arc<Notify>, config: AppConfig) -> Self {
        let (newest, current) = watch::channel(None);
        let watching = tokio::spawn(async move {
            loop {
                changed.notified().await;
                tokio::time::sleep(SETTLE).await;
                match read(&pool, &config).await {
                    Ok(schema) => drop(newest.send_replace(Some(Arc::new(schema)))),
                    Err(error) => {
                        tracing::warn!(%error, "cannot read the schema; trying again");
                        tokio::time::sleep(RETRY).await;
                        changed.notify_one();
                    }
                }
            }
        });
        Self { current, _watching: AbortOnDropHandle::new(watching) }
    }

    /// The newest schema, waiting for the first one no longer than `patience`.
    pub async fn current(&self, patience: Duration) -> Option<Arc<Schema>> {
        let mut current = self.current.clone();
        let first = current.wait_for(Option::is_some);
        tokio::time::timeout(patience, first).await.ok()?.ok()?.clone()
    }
}

async fn read(
    pool: &PgPool,
    config: &AppConfig,
) -> Result<Schema, Box<dyn std::error::Error + Send + Sync>> {
    let mut config = config.clone();
    config.role_settings = of_roles(pool).await?;
    let refused = configure(&mut config, db::postgrest_settings(pool).await?).err();
    let schemas = (&config.db_schemas, &config.db_extra_search_path);
    let mut cache = SchemaCache::load_with_search_path(pool, schemas.0, schemas.1).await?;
    // Only a trigger can call these, so they are not there to be called.
    cache.routines.retain(|_, overloads| {
        overloads.retain(|routine| routine.return_type.type_name() != Some("trigger"));
        !overloads.is_empty()
    });
    if let Some(refused) = &refused {
        tracing::error!("REST answers nothing: {refused}");
    }
    Ok(Schema { cache, config, refused })
}

/// `set role` does not bring a role's own settings with it, so they are applied by hand, as PostgREST does.
async fn of_roles(pool: &PgPool) -> Result<HashMap<String, RoleSettings>, sqlx::Error> {
    let settings: Vec<(String, String, String)> = sqlx::query_as(
        "select rolname::text, name, substr(own, length(name) + 2)
         from pg_catalog.pg_roles, unnest(rolconfig) own
         join pg_catalog.pg_settings on name = split_part(own, '=', 1)
         where context = 'user' and pg_has_role(oid, 'MEMBER')",
    )
    .fetch_all(pool)
    .await?;
    let mut roles = HashMap::<_, BTreeMap<_, _>>::new();
    for (role, name, value) in settings {
        roles.entry(role).or_default().insert(name, value);
    }
    let roles = roles.into_iter().map(|(role, own)| {
        // Postrust as published has no such field, and passes over it here.
        let mut settings: RoleSettings =
            serde_json::from_value(json!({ "settings": own })).expect("names and values are text");
        let isolation = own.get("default_transaction_isolation");
        settings.isolation_level = isolation.and_then(|level| IsolationLevel::parse_config(level));
        settings.statement_timeout =
            own.get("statement_timeout").and_then(|time| milliseconds(time));
        (role, settings)
    });
    Ok(roles.collect())
}

/// PostgreSQL's spelling of a time: milliseconds unless it names a unit.
fn milliseconds(text: &str) -> Option<u64> {
    let number = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let scale = match &text[number.len()..] {
        "us" => 0.001,
        "" | "ms" => 1.0,
        "s" => 1000.0,
        "min" => 60_000.0,
        "h" => 3_600_000.0,
        "d" => 86_400_000.0,
        _ => return None,
    };
    Some((number.trim().parse::<f64>().ok()? * scale).round_ties_even() as u64)
}

/// Takes over what the database tells PostgREST about itself, or says why not.
fn configure(config: &mut AppConfig, settings: Vec<(String, String)>) -> Result<(), String> {
    let names = |list: &str| list.split(',').map(|name| name.trim().into()).collect::<Vec<_>>();
    for (name, value) in settings {
        let taken = match &*name {
            "db_aggregates_enabled" => {
                value.parse().map(|on| config.db_aggregates_enabled = on).is_ok()
            }
            "db_max_rows" => value.parse().map(|rows| config.db_max_rows = Some(rows)).is_ok(),
            "db_pre_request" => {
                config.db_pre_request = Some(value.clone());
                true
            }
            "db_extra_search_path" => {
                config.db_extra_search_path = names(&value);
                true
            }
            "db_schemas" => {
                config.db_schemas = names(&value);
                !value.is_empty()
            }
            "db_anon_role" => value == "anon",
            "db_tx_end" => value == "commit",
            "openapi_mode" => {
                OpenApiMode::parse_config(&value).map(|mode| config.openapi_mode = mode).is_some()
            }
            "openapi_security_active" => {
                value.parse().map(|on| config.openapi_security_active = on).is_ok()
            }
            "openapi_server_proxy_uri" => {
                config.openapi_server_proxy_uri = Some(value.clone());
                let is_http = |uri: Uri| matches!(uri.scheme_str(), Some("http" | "https"));
                value.parse().is_ok_and(is_http)
            }
            // Whoever asks for a plan is refused by itself, and the other only makes a difference in speed.
            "db_plan_enabled" | "db_prepared_statements" => true,
            _ => false,
        };
        if !taken {
            // Anybody is told, so not what it is set to: it may be a secret.
            return Err(format!("what pgrst.{name} is set to is not supported by Umber"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn waits_for_a_schema_no_longer_than_asked() {
        let pool =
            crate::db::pool("postgres://nobody@127.0.0.1:1/none", 1, &Default::default()).unwrap();
        let changed = Arc::<Notify>::default();
        changed.notify_one();
        let schemas = Schemas::watch(pool, changed, AppConfig::default());
        assert!(schemas.current(Duration::from_secs(30)).await.is_none());
    }

    #[test]
    fn reads_times_as_postgresql_writes_them() {
        for (text, expected) in [
            ("250", Some(250)),
            ("250ms", Some(250)),
            ("3s", Some(3000)),
            ("2min", Some(120_000)),
            ("1h", Some(3_600_000)),
            ("1d", Some(86_400_000)),
            ("5000us", Some(5)),
            ("1.5s", Some(1500)),
            ("5 weeks", None),
            ("s", None),
        ] {
            assert_eq!(milliseconds(text), expected, "{text}");
        }
    }
}
