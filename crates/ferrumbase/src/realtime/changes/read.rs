//! Takes changes out of the slot, and keeps those that anybody watches.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use futures_util::TryStreamExt;
use sqlx::postgres::PgConnection;
use sqlx::{Error, Row as _};
use tokio::time::{Instant, sleep};

use super::backlog::{Backlog, Change};
use super::wal::{self, Cell, Message, Relation, Row};
use super::watch::Event;
use super::{Changes, PATIENCE, within};

/// Between looks at whether anything was written.
const PAUSE: Duration = Duration::from_millis(20);
const LONGEST_PAUSE: Duration = Duration::from_millis(500);
/// For the next change: PostgreSQL first reads all it has been asked for, a large transaction to its end.
const READING: Duration = Duration::from_secs(300);
/// Changes to a look, though never less than a transaction.
const ENOUGH: i32 = 1000;
/// Bytes of a row, by the longest messages, that are still read, to tell its short columns.
const LONGEST: usize = 64;
/// Bytes of a transaction, by the longest messages, that are told: 16 MiB as it comes.
const MOST: usize = 64;
/// Bytes PostgreSQL reads anew at every look before it is asked to move on.
const TIDY: i64 = 16 * 1024 * 1024;

fn size(row: &Option<Row>) -> usize {
    let cells = row.iter().flatten();
    cells.filter_map(Cell::text).map(str::len).sum()
}

/// How far it has read, by the end of what was written then.
#[derive(Default)]
struct Place(Option<String>);

impl Place {
    /// Whether there is nothing to read.
    fn is(&self, written_to: &str) -> bool {
        self.0.as_deref() == Some(written_to)
    }

    /// After as many messages as it takes at once there may be more, though nothing else is written.
    fn reach(&mut self, written_to: String, count: i32) {
        self.0 = (count < ENOUGH).then_some(written_to);
    }
}

impl Changes {
    /// Until nobody watches.
    pub async fn read(&self, reading: &mut PgConnection, backlog: &Backlog) -> Result<(), Error> {
        let mut place = Place::default();
        while !self.over() {
            let now = "select pg_current_wal_flush_lsn()::text, coalesce(
                         (select pg_wal_lsn_diff(pg_current_wal_flush_lsn(), restart_lsn)::bigint
                          from pg_replication_slots where slot_name = 'ferrumbase_' || pg_backend_pid()), 0)";
            let now = sqlx::query_as(now).fetch_one(&mut *reading);
            let (written_to, kept): (String, i64) = within(PATIENCE, now).await?;
            let is_old = place.is(&written_to);
            let (pause, count) =
                if is_old { (PAUSE, 0) } else { self.read_on(reading, backlog, kept).await? };
            place.reach(written_to, count);
            sleep(pause).await;
        }
        Ok(())
    }

    /// Reads what is new, and says how long to wait then, and how many messages that was. `kept` is what PostgreSQL keeps for it, in bytes.
    async fn read_on(
        &self,
        reading: &mut PgConnection,
        backlog: &Backlog,
        kept: i64,
    ) -> Result<(Duration, i32), Error> {
        if u64::try_from(kept).is_ok_and(|kept| kept > self.max_wal) {
            let message = format!("PostgreSQL has to keep {kept} bytes for it, more than it may");
            return Err(Error::Protocol(message));
        }
        let since = Instant::now();
        let count = self.read_some(reading, backlog).await?;
        if kept > TIDY {
            let tidy = sqlx::query("select realtime.tidy_changes()").execute(&mut *reading);
            within(PATIENCE, tidy).await?;
        }
        // It may have read much that nobody watches, or read it again; most of its time is to be others'.
        let pause = (since.elapsed() * 3).clamp(PAUSE, LONGEST_PAUSE);
        Ok((if count < ENOUGH { pause } else { PAUSE }, count))
    }

    /// How many messages there were.
    async fn read_some(&self, reading: &mut PgConnection, backlog: &Backlog) -> Result<i32, Error> {
        let longest =
            i32::try_from(self.max_message_size.saturating_mul(LONGEST)).unwrap_or(i32::MAX);
        let most = self.max_message_size.saturating_mul(MOST);

        let mut relations: HashMap<u32, Arc<Relation>> = HashMap::new();
        // Listed once the answer comes, which holds nothing newer: whoever begins after that needs none of it.
        let mut watchers = None;
        // Asked of every change, so the answer is kept.
        let mut watched: HashMap<(u32, Event), bool> = HashMap::new();
        let (mut id, mut committed, mut kept) = (0, 0, 0);
        // Of this transaction, what was left out and is known to be.
        let mut left_out = HashSet::new();
        let mut count = 0;
        let changes = sqlx::query("select read_changes from realtime.read_changes($1, $2)");
        let mut changes = changes.bind(ENOUGH).bind(longest).fetch(reading);
        while let Some(row) = within(READING, changes.try_next()).await? {
            count += 1;
            let message = wal::read(row.try_get(0)?);
            let message = message.ok_or_else(|| Error::Protocol("cannot read a change".into()))?;
            let (oid, event, new, old) = match message {
                Message::Begin { committed: at, transaction } => {
                    (id, committed, kept) = (transaction, at, 0);
                    left_out.clear();
                    continue;
                }
                Message::Relation(relation) => {
                    relations.insert(relation.oid, Arc::new(relation));
                    continue;
                }
                Message::Other => continue,
                Message::Insert { relation, new } => (relation, Event::Insert, Some(new), None),
                Message::Update { relation, old, new } => (relation, Event::Update, Some(new), old),
                Message::Delete { relation, old } => (relation, Event::Delete, None, Some(old)),
                Message::Cut { relation, kind: b'I' } => (relation, Event::Insert, None, None),
                Message::Cut { relation, kind: b'U' } => (relation, Event::Update, None, None),
                Message::Cut { relation, .. } => (relation, Event::Delete, None, None),
            };
            let Some(relation) = relations.get(&oid) else { continue };
            let is_watched = watched.entry((oid, event)).or_insert_with(|| {
                let watchers = watchers.get_or_insert_with(|| self.all());
                let mut watches = watchers.iter().flat_map(|watcher| &watcher.watches);
                watches.any(|(_, watch)| watch.covers(event, &relation.schema, &relation.table))
            });
            if !*is_watched {
                continue;
            }
            // What it takes to hold it, beside the text.
            let size = 256 + 32 * relation.columns.len() + size(&new) + size(&old);
            kept += size;
            let (mut new, mut old) = (new, old);
            if kept > most {
                (new, old) = (None, None);
            }
            let is_left_out = new.is_none() && old.is_none();
            if is_left_out && !left_out.insert((oid, event)) {
                continue;
            }
            let size = if is_left_out { 256 } else { size };
            let change = Change { relation: relation.clone(), event, new, old, committed, size };
            backlog.add(id, change).await;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_on_until_there_is_no_more() {
        let mut place = Place::default();
        assert!(!place.is("0/1"));
        place.reach("0/1".into(), ENOUGH);
        assert!(!place.is("0/1"));
        place.reach("0/1".into(), ENOUGH - 1);
        assert!(place.is("0/1") && !place.is("0/2"));
    }
}
