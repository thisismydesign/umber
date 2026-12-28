//! What the database asks of the server by itself: requests of `net.http_*` and webhooks, and scheduled jobs. Without
//! any it costs nothing but the notices it waits for.

mod cron;
mod net;

use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::PgPool;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::sleep_until;
use tokio_util::task::AbortOnDropHandle;

use crate::bootstrap::CRON_ROLE;
use crate::config::Config;
use crate::db;
use crate::notices::Notices;
pub use net::{may_reach, trusting};

/// Ends when the last clone is dropped.
#[derive(Clone)]
pub struct Background {
    stopping: watch::Sender<bool>,
    _working: Arc<[AbortOnDropHandle<()>; 2]>,
    /// Heard for as long as this is there, by the REST API too.
    _notices: Notices,
}

/// Told when to begin nothing more.
type Stopping = watch::Receiver<bool>;

impl Background {
    /// Must run inside a Tokio runtime.
    pub fn start(config: &Config, pool: &PgPool, notices: Notices) -> Result<Self, sqlx::Error> {
        let login = db::options(&config.database_url_as(CRON_ROLE))?;
        let options = login.application_name("umber cron");
        let login = db::Login { options, vault_keys: config.encryption_keys.for_vault() };
        let stopping = watch::Sender::new(false);
        let net = net::Net::new(pool.clone(), config.net_private_addresses);
        let cron = cron::Cron::new(pool.clone(), login);
        let working = [
            tokio::spawn(net.work(notices.net.clone(), stopping.subscribe())),
            tokio::spawn(cron.work(notices.cron.clone(), stopping.subscribe())),
        ];
        let _working = Arc::new(working.map(AbortOnDropHandle::new));
        Ok(Self { stopping, _working, _notices: notices })
    }

    /// Lets what is under way finish until then.
    pub async fn stop(&self, deadline: Instant) {
        self.stopping.send_replace(true);
        tokio::select! {
            () = self.stopping.closed() => {}
            () = sleep_until(deadline.into()) => {}
        }
    }
}

/// Waits for all of them, panics aside.
async fn finish<T: 'static>(mut tasks: JoinSet<T>) {
    while tasks.join_next().await.is_some() {}
}

async fn asked_to_stop(stopping: &mut Stopping) {
    let _ = stopping.wait_for(|stopping| *stopping).await;
}

/// Without a time, for ever.
async fn wait(time: Option<Duration>) {
    match time {
        Some(time) => tokio::time::sleep(time).await,
        None => std::future::pending().await,
    }
}

/// Whether what the server calls is not there: nobody prepared this database for it, or the real extension is.
fn is_absent(error: &sqlx::Error) -> bool {
    let code = error.as_database_error().and_then(|error| error.code());
    matches!(code.as_deref(), Some("3F000" | "42883" | "42P01"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::EncryptionKeys;

    #[tokio::test]
    async fn knows_what_is_not_there() {
        let url = std::env::var("TEST_DATABASE_URL").unwrap();
        let pool = db::pool(&url, 1, &EncryptionKeys::default()).unwrap();
        for (sql, absent) in [
            ("select umber_not.here()", true),
            ("select not_here()", true),
            ("select * from not_here", true),
            ("select 1 / 0", false),
        ] {
            let error = sqlx::raw_sql(sql).execute(&pool).await.unwrap_err();
            assert_eq!(is_absent(&error), absent, "{sql}");
        }
    }

    #[tokio::test]
    async fn stops_when_it_is_done_or_out_of_time() {
        let nowhere = "postgres://nobody@127.0.0.1:1/none";
        let secret = "a-secret-for-tests-that-is-long-enough";
        let config = Config::new(nowhere, secret, "a", "b").unwrap();
        let start = || {
            let pool = db::pool(nowhere, 1, &config.encryption_keys).unwrap();
            Background::start(&config, &pool, Notices::listen(nowhere.into())).unwrap()
        };
        let (since, soon) = (Instant::now(), Duration::from_millis(200));
        start().stop(since + Duration::from_secs(60)).await;
        assert!(since.elapsed() < Duration::from_secs(5));
        let busy = start();
        let _working = busy.stopping.subscribe();
        let since = Instant::now();
        busy.stop(since + soon).await;
        assert!(since.elapsed() >= soon);
    }
}
