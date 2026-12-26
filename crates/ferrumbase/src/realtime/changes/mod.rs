//! What changes in the database, told to whoever watches it and may see it.
//!
//! PostgreSQL keeps what it writes until every replication slot has read it, so a slot nobody reads fills the disk. This
//! one is temporary: it is there while somebody watches, and gone with its connection, whatever ends that. What is
//! changed until there is another is not told, which the watchers are told.
//!
//! One connection reads and another asks who may see what, since an error ends the slot of the connection it is on.

mod backlog;
mod check;
mod pattern;
mod read;
mod tell;
mod wal;
mod watch;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgConnection;
use tokio::sync::{Notify, OnceCell, Semaphore, oneshot, watch as channel};
use tokio::time::{sleep, timeout};
use tokio_util::task::AbortOnDropHandle;

use super::hub::{Hub, Outbox, Queued};
use crate::db::{self, Caller, Login};
use backlog::Backlog;
pub use check::Problem;
pub use watch::Watch;

const RETRY: Duration = Duration::from_secs(1);
/// Before a subscription that could not be checked is tried again.
const RETRY_CHECK: Duration = Duration::from_secs(5);
const PATIENCE: Duration = Duration::from_secs(5);
/// A slot begins once every transaction under way has ended.
const OPENING: Duration = Duration::from_secs(300);
const MISSED: &str = "Changes may have been missed";
const SUBSCRIBED: &str = "Subscribed to PostgreSQL";
/// Subscriptions checked at once, on the connections that requests use too.
const CHECKS: usize = 2;

/// Whom the policies are asked about.
pub struct Asker {
    caller: Caller,
    /// Tells one from another, so that each is asked about once.
    key: String,
}

impl Asker {
    pub fn new(caller: Caller) -> Arc<Self> {
        let key = format!("{} {}", caller.role, caller.claims);
        Arc::new(Self { caller, key })
    }
}

/// Somebody who watches, on one channel.
pub struct Watcher {
    /// As the client calls it.
    pub topic: String,
    /// The client's name for this stay in it, in JSON.
    pub join_ref: String,
    /// Joined as clients did before there were bindings: told the event by its name, and no ids.
    pub old: bool,
    pub outbox: Arc<Outbox>,
    pub watches: Vec<(u32, Watch)>,
    /// Changes with the token.
    pub asker: Mutex<Arc<Asker>>,
    /// Watches no longer, since a filter turned out not to work.
    pub failed: AtomicBool,
}

impl Watcher {
    fn asker(&self) -> Arc<Asker> {
        self.asker.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn renew(&self, caller: Caller) {
        *self.asker.lock().unwrap_or_else(PoisonError::into_inner) = Asker::new(caller);
    }

    fn say(&self, status: &str, message: &str) {
        let name = self.topic.strip_prefix("realtime:");
        let payload = json!({
            "extension": "postgres_changes", "status": status, "message": message, "channel": name,
        });
        let message = self.outbox.protocol.message(
            &self.join_ref,
            "null",
            &self.topic,
            "system",
            &payload.to_string(),
        );
        self.outbox.put(Queued { message, source: None });
    }

    /// Says that it was not told of something, and that it will be from here on.
    fn miss(&self) {
        if !self.failed.load(Ordering::Relaxed) {
            self.say("error", MISSED);
            self.say("ok", SUBSCRIBED);
        }
    }

    fn fail(&self, message: &str) {
        if !self.failed.swap(true, Ordering::Relaxed) {
            self.say("error", message);
        }
    }
}

/// Whether changes are being followed, and how many times that failed.
#[derive(Clone, Copy, Default)]
struct State {
    up: bool,
    gaps: u64,
}

pub struct Changes {
    hub: Arc<Hub>,
    pool: PgPool,
    /// Logs in for connections of its own.
    url: String,
    /// Policies may read the vault.
    vault_keys: String,
    /// Bytes; a longer change is told without its longer columns.
    max_message_size: usize,
    /// Bytes PostgreSQL may have to keep for the slot.
    max_wal: u64,
    watchers: Mutex<HashMap<u64, Arc<Watcher>>>,
    count: AtomicU64,
    wanted: Notify,
    state: channel::Sender<State>,
    checks: Semaphore,
    /// PostgreSQL has been seen to log what this needs.
    possible: OnceCell<()>,
}

/// In the list of those who watch, for as long as this is there.
struct Listed<'a>(&'a Changes, u64);

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.0.watchers().remove(&self.1);
    }
}

/// Keeps a watcher watching.
pub struct Watching {
    pub watcher: Arc<Watcher>,
    _task: AbortOnDropHandle<()>,
}

async fn within<T>(
    patience: Duration,
    answer: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, sqlx::Error> {
    timeout(patience, answer).await.map_err(|_| sqlx::Error::PoolTimedOut)?
}

/// A number for what a client watches, the same whenever it asks for the same.
pub fn number(wanted: &Value) -> u32 {
    let hash = wanted.to_string().bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    });
    (hash >> 33) as u32
}

impl Changes {
    pub fn new(
        hub: Arc<Hub>,
        pool: PgPool,
        url: &str,
        vault_keys: String,
        max_message_size: usize,
        max_wal: u64,
    ) -> Self {
        Self {
            hub,
            pool,
            url: url.into(),
            vault_keys,
            max_message_size,
            max_wal,
            watchers: Mutex::default(),
            count: AtomicU64::new(0),
            wanted: Notify::new(),
            state: channel::Sender::new(State::default()),
            checks: Semaphore::new(CHECKS),
            possible: OnceCell::new(),
        }
    }

    fn watchers(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Watcher>>> {
        self.watchers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Those who watch now.
    fn all(&self) -> Vec<Arc<Watcher>> {
        let watchers = self.watchers();
        watchers.values().filter(|one| !one.failed.load(Ordering::Relaxed)).cloned().collect()
    }

    /// Whether anybody can watch.
    pub async fn refusal(&self) -> Result<(), Problem> {
        let level = async {
            let level = sqlx::query_scalar("select current_setting('wal_level')");
            let level: String =
                level.fetch_one(&self.pool).await.map_err(|_| Problem::Unanswered)?;
            (level == "logical").then_some(()).ok_or_else(|| {
                Problem::Wrong(format!(
                    "NotSupported: Postgres changes need PostgreSQL's wal_level to be logical, and it is {level}; \
                     change it with `alter system set wal_level = logical` and restart PostgreSQL"
                ))
            })
        };
        self.possible.get_or_try_init(|| level).await.copied()
    }

    /// Has a watcher told of what it watches, unless something is `wrong` with it. `ready`, if anybody waits for it, hears
    /// once whether that works out.
    pub fn watch(
        self: &Arc<Self>,
        watcher: Watcher,
        wrong: Option<String>,
        ready: Option<oneshot::Sender<Result<(), String>>>,
    ) -> Watching {
        let watcher = Arc::new(watcher);
        let task = tokio::spawn(self.clone().keep(watcher.clone(), wrong, ready));
        Watching { watcher, _task: AbortOnDropHandle::new(task) }
    }

    async fn keep(
        self: Arc<Self>,
        watcher: Arc<Watcher>,
        mut wrong: Option<String>,
        mut ready: Option<oneshot::Sender<Result<(), String>>>,
    ) {
        while wrong.is_none() {
            match self.check(&watcher).await {
                Ok(()) => break,
                Err(Problem::Wrong(reason)) => wrong = Some(reason),
                Err(Problem::Unanswered) => {
                    watcher.say("error", super::connection::UNANSWERED);
                    sleep(RETRY_CHECK).await;
                }
            }
        }
        if let Some(reason) = wrong {
            if let Some(ready) = ready {
                let _ = ready.send(Err(format!("RealtimeDisabledForConfiguration: {reason}")));
            }
            watcher.say("error", &reason);
            return;
        }
        let id = self.count.fetch_add(1, Ordering::Relaxed);
        self.watchers().insert(id, watcher.clone());
        let _listed = Listed(&self, id);
        self.wanted.notify_one();
        let mut state = self.state.subscribe();
        let (mut gaps, mut in_trouble) = (state.borrow().gaps, false);
        loop {
            let news = state.wait_for(|state| state.up || !in_trouble && state.gaps != gaps);
            let Ok(now) = news.await.map(|state| *state) else { return };
            if !now.up {
                watcher.say("error", super::connection::UNANSWERED);
                in_trouble = true;
                continue;
            }
            // Before the message, which has the connection look.
            if let Some(ready) = ready.take() {
                let _ = ready.send(Ok(()));
            }
            watcher.say("ok", SUBSCRIBED);
            gaps = now.gaps;
            let _ = state.wait_for(|state| state.gaps != gaps).await;
            watcher.say("error", MISSED);
            in_trouble = true;
        }
    }

    pub async fn run(self: Arc<Self>) {
        // The last connection that read, by process and start: if it died unnoticed, PostgreSQL still has it and its slot.
        let mut last = None;
        loop {
            self.wanted.notified().await;
            while !self.all().is_empty() {
                if let Err(error) = self.follow(&mut last).await {
                    tracing::warn!(%error, "cannot follow the database's changes; trying again");
                    self.state
                        .send_modify(|state| *state = State { up: false, gaps: state.gaps + 1 });
                    sleep(RETRY).await;
                }
            }
        }
    }

    /// A connection that writes times and numbers the same way whatever the database's settings are.
    async fn connect(&self, vault_keys: &str) -> Result<PgConnection, sqlx::Error> {
        let login = Login { options: db::options(&self.url)?, vault_keys: vault_keys.into() };
        let mut connection = within(PATIENCE, login.connect()).await?;
        let settings = "set jit = off; set statement_timeout = 0; set lock_timeout = 0; set idle_session_timeout = 0; \
            set timezone = 'UTC'; set datestyle = 'ISO'; set bytea_output = 'hex'; \
            set intervalstyle = 'postgres'; set extra_float_digits = 1; set plan_cache_mode = force_custom_plan; \
            set tcp_keepalives_idle = 10; set tcp_keepalives_interval = 5; set tcp_keepalives_count = 3";
        within(PATIENCE, sqlx::raw_sql(settings).execute(&mut connection)).await?;
        Ok(connection)
    }

    /// Until nobody watches.
    async fn follow(&self, last: &mut Option<(i32, String)>) -> Result<(), sqlx::Error> {
        let mut reading = self.connect("").await?;
        let mut telling = self.connect(&self.vault_keys).await?;
        let end = "select count(pg_terminate_backend(pid)) from pg_stat_activity
                   where pid = $1 and backend_start::text = $2";
        let (process, since) = last.take().unzip();
        let end = sqlx::query(end).bind(process).bind(since).execute(&mut telling);
        within(PATIENCE, end).await?;
        let this =
            "select pid, backend_start::text from pg_stat_activity where pid = pg_backend_pid()";
        *last = Some(within(PATIENCE, sqlx::query_as(this).fetch_one(&mut reading)).await?);
        within(PATIENCE, sqlx::raw_sql("set role service_role").execute(&mut reading)).await?;
        let settings =
            "set role service_role; set statement_timeout = '5s'; set lock_timeout = '1s'";
        within(PATIENCE, sqlx::raw_sql(settings).execute(&mut telling)).await?;
        // Where Supabase has its extensions, such as `citext`, whose operators are found only so.
        let path = "select set_config('search_path', current_setting('search_path') || ', extensions', false)";
        within(PATIENCE, sqlx::query(path).execute(&mut telling)).await?;
        let open = sqlx::query("select realtime.open_changes()").execute(&mut reading);
        within(OPENING, open).await?;

        self.state.send_modify(|state| state.up = true);
        let backlog = Backlog::new(self.max_message_size);
        tokio::select! {
            read = self.read(&mut reading, &backlog) => read,
            told = self.tell(&mut telling, &backlog) => told,
        }?;
        Ok(())
    }

    /// Whether nobody watches any more. Whoever begins to finds it down, and waits for the next.
    fn over(&self) -> bool {
        let empty = self.all().is_empty();
        if empty {
            self.state.send_modify(|state| state.up = false);
        }
        let over = empty && self.all().is_empty();
        self.state.send_if_modified(|state| std::mem::replace(&mut state.up, !over) == over);
        over
    }
}
