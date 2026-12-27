//! What the database broadcasts, on a connection of its own that is there only while somebody has joined a channel.
//!
//! `realtime.messages` says which transaction wrote a row, so what to deliver is what the last snapshot did not hold
//! yet, whenever it was committed. Transactions take turns, a page at a time, so that a large one holds up nobody; what is
//! left of each is remembered here, and a lost connection goes on from there.
//!
//! The notification says only that there is something to read. It ends PostgreSQL's group commit, so writers send it only
//! while the server is asleep, which it shows by holding a lock.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::{PgListener, PgRow};
use sqlx::{Error, FromRow, Row};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep, timeout};

use uuid::Uuid;

use super::database::{Snapshot, Stored, code, stored};
use super::hub::{Hub, Topic};
use crate::db;

const CHANNEL: &str = "ferrumbase_realtime";
const RETRY: Duration = Duration::from_secs(1);
/// Longest without a word from the database; then it is asked, in case the connection is gone.
const SILENCE: Duration = Duration::from_secs(10);
const PATIENCE: Duration = Duration::from_secs(5);
/// For a page, which PostgreSQL itself gives up on a little sooner.
const READING: Duration = Duration::from_secs(65);
/// How long there must have been nothing before the server goes to sleep. Woken again at once by writers who then all
/// notify, and commit one after another, it would find the next moment of quiet between two of them.
const QUIET: Duration = Duration::from_millis(100);
/// Between looks while it is awake; longer when only a transaction that is not done keeps it so.
const SHORTEST: Duration = Duration::from_millis(10);
const LONGEST: Duration = Duration::from_millis(200);
/// Transactions known to be new, and rows in a page, at most.
const PAGE: usize = 1000;
/// Bytes in a page, by the longest messages it may hold: a quarter of what a client may lag behind by.
const PAGE_MESSAGES: usize = 4;
/// Bytes one transaction may broadcast, by the longest messages: 1 GiB as it comes. The rest is left out.
const MOST_MESSAGES: usize = 4096;

/// What is left to tell of a transaction.
struct Work {
    transaction: u64,
    /// The last row told.
    at: String,
    id: Uuid,
    /// Bytes told.
    told: usize,
}

/// Where the feed is, which outlives its connection.
struct Position {
    seen: Option<Snapshot>,
    todo: VecDeque<Work>,
    /// Transactions to read together: one alone after a failure, to find which it was.
    together: usize,
    /// Rows to read for a page. What is stored compressed only shows its length when read, so the last page tells.
    rows: usize,
    /// The last connection, by process and start: if it died unnoticed, PostgreSQL still has it, its lock and its query.
    session: Option<(i32, String)>,
}

pub struct Feed {
    hub: Arc<Hub>,
    /// Logs in for it.
    url: String,
    max_message_size: usize,
    /// Somebody has joined a channel.
    pub wanted: Notify,
    /// Whether what is committed from here on will be delivered.
    pub up: watch::Sender<bool>,
}

async fn within<T>(
    patience: Duration,
    answer: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    timeout(patience, answer).await.map_err(|_| Error::PoolTimedOut)?
}

async fn answered<T>(answer: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    within(PATIENCE, answer).await
}

/// Whether the rows are to blame, such as one too long for PostgreSQL to write out, and would be again.
fn is_unreadable(error: &Error) -> bool {
    code(error).is_some_and(|code| code == "57014" || ["22", "54", "XX"].contains(&&code[..2]))
}

impl Feed {
    pub fn new(hub: Arc<Hub>, url: &str, max_message_size: usize) -> Self {
        let (wanted, up) = (Notify::new(), watch::Sender::new(false));
        Self { hub, url: url.into(), max_message_size, wanted, up }
    }

    /// Whether, before long, nothing is missed any more. Whoever asks has joined already.
    pub async fn is_up(&self) -> bool {
        self.wanted.notify_one();
        let mut up = self.up.subscribe();
        timeout(PATIENCE, up.wait_for(|up| *up)).await.is_ok()
    }

    pub async fn run(self: Arc<Self>) {
        loop {
            self.wanted.notified().await;
            let mut position = Position {
                seen: None,
                todo: VecDeque::new(),
                together: PAGE,
                rows: PAGE_MESSAGES,
                session: None,
            };
            while let Err(error) = self.follow(&mut position).await {
                tracing::warn!(%error, "cannot follow the database's broadcasts; trying again");
                self.up.send_replace(false);
                sleep(RETRY).await;
            }
        }
    }

    /// Until nobody is in a channel.
    async fn follow(&self, position: &mut Position) -> Result<(), Error> {
        let own = db::pool(&self.url, 1, &Default::default())?;
        let mut listener = answered(PgListener::connect_with(&own)).await?;
        // A new connection would not hold the lock.
        listener.eager_reconnect(false);
        answered(listener.listen(CHANNEL)).await?;
        let (process, since) = position.session.take().unzip();
        let last = "select count(pg_terminate_backend(pid)) from pg_stat_activity
                    where pid = $1 and backend_start::text = $2";
        let last = sqlx::query(last).bind(process).bind(since).execute(&mut listener);
        answered(last).await?;
        let this =
            "select pid, backend_start::text from pg_stat_activity where pid = pg_backend_pid()";
        position.session = Some(answered(sqlx::query_as(this).fetch_one(&mut listener)).await?);
        // The index has what is asked for, whatever the planner makes of a table that has just grown.
        let settings = "set role service_role; set statement_timeout = '60s'; set enable_seqscan = off;
            set tcp_keepalives_idle = 10; set tcp_keepalives_interval = 5; set tcp_keepalives_count = 3";
        answered(sqlx::raw_sql(settings).execute(&mut listener)).await?;
        // A restored backup brings the transactions of another server, which may lie in the future of this one.
        // Some at a time, so that a failure does not undo the rest.
        let foreign =
            "update realtime.messages set ferrumbase_xact = null where (id, inserted_at) in (
              select id, inserted_at from realtime.messages
              where ferrumbase_xact >= pg_snapshot_xmax(pg_current_snapshot())
              order by ferrumbase_xact, inserted_at, id limit 20000
            )";
        while within(READING, sqlx::query(foreign).execute(&mut listener)).await?.rows_affected()
            > 0
        {}
        let now = sqlx::query_scalar("select pg_current_snapshot()::text").fetch_one(&mut listener);
        let now: String = answered(now).await?;
        let now = Snapshot::read(&now);
        if position.seen.as_ref().map(Snapshot::end) > now.as_ref().map(Snapshot::end)
            || position.seen.is_none()
        {
            position.todo.clear();
            position.seen = now;
        }
        self.up.send_replace(true);

        let (mut asleep, mut pause, mut last) = (false, SHORTEST, Instant::now());
        while !self.over() {
            if self.look(&mut listener, position, asleep).await? {
                (pause, last) = (SHORTEST, Instant::now());
            }
            asleep = false;
            if !position.todo.is_empty() {
                continue;
            }
            if last.elapsed() > QUIET {
                // Fails while a transaction that did not notify is still under way.
                let lock =
                    "select pg_try_advisory_lock(hashtextextended('ferrumbase_realtime', 0))";
                asleep = answered(sqlx::query_scalar(lock).fetch_one(&mut listener)).await?;
                pause = (pause * 2).min(LONGEST);
            }
            if !asleep {
                sleep(pause).await;
                continue;
            }
            // Committed since the last look, and before anyone saw the lock.
            let late = self.look(&mut listener, position, false).await?;
            last = if late { Instant::now() } else { last };
            let silence = if late { Duration::ZERO } else { SILENCE };
            let woken = timeout(silence, listener.try_recv()).await;
            let there = woken.map_or(Ok(true), |woken| woken.map(|woken| woken.is_some()));
            there?.then_some(()).ok_or(Error::PoolClosed)?;
        }
        Ok(())
    }

    /// Whether nobody needs this any more. Whoever joins from then on finds it down, and waits for the next.
    fn over(&self) -> bool {
        let empty = self.hub.is_empty();
        if empty {
            self.up.send_replace(false);
        }
        let over = empty && self.hub.is_empty();
        self.up.send_if_modified(|up| std::mem::replace(up, !over) == over);
        over
    }

    /// Finds out what is new and tells a page of it; false when there was nothing. `wake` lets writers go without
    /// notifying.
    async fn look(
        &self,
        listener: &mut PgListener,
        position: &mut Position,
        wake: bool,
    ) -> Result<bool, Error> {
        // Also shows, before what may take long, that the connection is still there.
        let wake = if wake { "select pg_advisory_unlock_all()" } else { "select" };
        answered(sqlx::query(wake).execute(&mut *listener)).await?;
        while position.todo.len() < PAGE && self.find(listener, position).await? {}
        let some = position.together.min(position.rows).min(position.todo.len());
        if some == 0 {
            return Ok(false);
        }
        let rows = within(READING, self.read(listener, position, some)).await;
        let rows = rows.map_or_else(
            |e| if is_unreadable(&e) { Ok(Err(e)) } else { Err(e) },
            |rows| Ok(Ok(rows)),
        );
        match rows? {
            Ok(rows) => {
                self.tell(position, some, &rows)?;
                position.together = (some * 2).clamp(position.together, PAGE);
                self.leave_out(listener, position).await;
                self.hub.settle().await;
            }
            Err(error) if some == 1 => {
                let transaction = position.todo.pop_front().map(|work| work.transaction);
                tracing::error!(%error, transaction, "left out a transaction's broadcasts");
            }
            Err(_) => position.together = 1,
        }
        Ok(true)
    }

    /// Adds the transactions that were not committed when last seen, and are now; true when there may be more.
    async fn find(
        &self,
        listener: &mut PgListener,
        position: &mut Position,
    ) -> Result<bool, Error> {
        // From one to the next, past all the rows of each. Those still running are stepped over, since their rows would
        // be looked at one by one to find that they do not count yet. None from here on can be this server's own.
        const NEW: &str = "
            with recursive now as materialized (select pg_current_snapshot() as now),
            running as materialized (select pg_snapshot_xip(now) as transaction from now),
            new (at, found) as (
              select $1::text::xid8, false
              union all
              select coalesce(hit, stop), hit is not null
              from new, now, lateral (
                select coalesce(
                  (select transaction from running where transaction > at order by transaction limit 1),
                  pg_snapshot_xmax(now)
                ) as stop
              ) next, lateral (
                select (
                  select ferrumbase_xact from realtime.messages
                  where ferrumbase_xact > at and ferrumbase_xact < stop order by ferrumbase_xact limit 1
                ) as hit
              ) here
              where at < pg_snapshot_xmax(now)
            )
            select now::text, array(select at::text from new where found limit $3), array(
              select old from unnest($2::text[]) old
              where old::xid8 not in (select transaction from running)
                and exists (select from realtime.messages where ferrumbase_xact = old::xid8)
            ) from now";
        let Some(seen) = &position.seen else { return Ok(false) };
        let running: Vec<_> = seen.running().iter().map(u64::to_string).collect();
        let last = seen.end().saturating_sub(1).to_string();
        let new = sqlx::query_as(NEW).bind(last).bind(running).bind(PAGE as i64);
        let (now, new, old): (String, Vec<String>, Vec<String>) =
            within(READING, new.fetch_one(listener)).await?;
        let last = new.last().filter(|_| new.len() == PAGE).and_then(|last| last.parse().ok());
        let work = |transaction: String| Work {
            transaction: transaction.parse().unwrap_or_default(),
            at: "-infinity".into(),
            id: Uuid::nil(),
            told: 0,
        };
        position.todo.extend(old.into_iter().chain(new).map(work));
        position.seen = Snapshot::read(&now).map(|now| now.up_to(last));
        Ok(last.is_some())
    }

    /// The next rows of the first transactions in line: a page of them, or fewer when they are long. What they take as
    /// stored is looked at first, so that those left for later are not read each time.
    async fn read(
        &self,
        listener: &mut PgListener,
        position: &Position,
        some: usize,
    ) -> Result<Vec<PgRow>, Error> {
        const NEXT: &str = concat!(
            "with keys as (
               select turn, id, inserted_at
               from unnest($2::text[]::xid8[], $3::text[]::timestamp[], $4::uuid[])
                 with ordinality as work (transaction, at, last, turn)
               cross join lateral (
                 select id, inserted_at from realtime.messages
                 where ferrumbase_xact = transaction and (inserted_at, id) > (at, last)
                 order by inserted_at, id limit $5
               ) rows
               order by turn, inserted_at, id limit $5
             ), long as (
               select turn, id, inserted_at,
                 sum(coalesce(pg_column_size(payload), 0) + coalesce(pg_column_size(binary_payload), 0))
                 over (order by turn, inserted_at, id rows between unbounded preceding and 1 preceding) as before
               from realtime.messages join keys using (id, inserted_at)
             ), few as (
               select turn, id, inserted_at from long where coalesce(before, 0) < $6
             ), page as materialized (",
            stored!("from realtime.messages join few using (id, inserted_at)", ", turn, skip_broadcast"),
            "), sized as (
               select *, sum(coalesce(octet_length(payload), 0) + coalesce(octet_length(binary_payload), 0))
                 over (order by turn, inserted_at, id rows between unbounded preceding and 1 preceding) as before
               from page
             )
             select *, inserted_at::text as at, (select count(*) from keys) as keys,
               event is not null and private is not null and not skip_broadcast as wanted
             from sized where coalesce(before, 0) < $6 order by turn, inserted_at, id"
        );
        let work = || position.todo.iter().take(some);
        sqlx::query(NEXT)
            .bind(self.max_message_size as i64)
            .bind(work().map(|work| work.transaction.to_string()).collect::<Vec<_>>())
            .bind(work().map(|work| work.at.clone()).collect::<Vec<_>>())
            .bind(work().map(|work| work.id).collect::<Vec<_>>())
            .bind(position.rows as i64)
            .bind((self.max_message_size * PAGE_MESSAGES) as i64)
            .fetch_all(listener)
            .await
    }

    /// Tells a page of the first `some` in line. Those it held all of are done; the one it ended in goes to the back, if
    /// the page was full.
    fn tell(&self, position: &mut Position, some: usize, rows: &[PgRow]) -> Result<(), Error> {
        let (mut done, mut full, limit) = (some, false, position.rows);
        for (at, row) in rows.iter().enumerate() {
            let turn = row.try_get::<i64, _>("turn")? as usize - 1;
            let mut size = 0;
            if row.try_get("wanted")? {
                let message = Stored::from_row(row)?;
                let topic = Topic { private: message.private, name: message.topic.clone() };
                match message.payload() {
                    Some(payload) => {
                        self.hub.announce(&topic, message.id, message.transaction(), &payload);
                    }
                    None => {
                        tracing::warn!(id = %message.id, "a broadcast too long, or without a payload");
                    }
                }
                size = message.size();
            }
            let work = &mut position.todo[turn];
            work.told += size;
            let keys = row.try_get::<i64, _>("keys")? as usize;
            if at + 1 == rows.len() && (rows.len() < keys || keys == limit) {
                (work.at, work.id) = (row.try_get("at")?, row.try_get("id")?);
                (done, full) = (turn, rows.len() < keys || keys == PAGE);
                position.rows = (rows.len() * 2).min(PAGE);
            }
        }
        position.todo.drain(..done);
        if full {
            position.todo.rotate_left(1);
        }
        Ok(())
    }

    /// Gives up on the transaction whose turn it just was, once it has broadcast more than anybody can want.
    async fn leave_out(&self, listener: &mut PgListener, position: &mut Position) {
        let most = self.max_message_size.saturating_mul(MOST_MESSAGES);
        if let Some(work) = position.todo.pop_back_if(|work| work.told > most) {
            let rest = "select count(*) from realtime.messages
                        where ferrumbase_xact = $1::text::xid8 and (inserted_at, id) > ($2::text::timestamp, $3)";
            let rest = sqlx::query_scalar(rest).bind(work.transaction.to_string());
            let rest = rest.bind(work.at).bind(work.id).fetch_one(listener);
            let rest: Option<i64> = within(READING, rest).await.ok();
            let transaction = work.transaction;
            tracing::error!(transaction, rest, "left out the rest of a transaction");
        }
    }
}
