//! What the database decides and keeps: who may do what in a private channel, and the broadcasts it has made.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgRow;
use sqlx::{FromRow, PgPool, Row};
use tokio::sync::Notify;
use uuid::Uuid;

use super::frames::{Content, Payload};
use crate::db::{self, Caller};

/// What a policy tells apart by a row's `extension`.
pub const BROADCAST: &str = "broadcast";
pub const PRESENCE: &str = "presence";
pub const PERSISTENCE: &str = "persistence";

const RETRY: Duration = Duration::from_secs(1);
/// Often enough for a server that was asleep at midnight; what it does is done days ahead.
const TENDING: Duration = Duration::from_secs(3600);
/// After the table was in use, for which others had to wait too.
const TENDING_LATER: Duration = Duration::from_secs(60);
const MAX_REPLAY: i64 = 25;

#[derive(Clone)]
pub struct Database {
    pool: PgPool,
    /// Bytes of one broadcast.
    max_message_size: i64,
    /// The table has no room for today, as after days without this server.
    neglected: Arc<Notify>,
}

/// What had been committed at some moment, as PostgreSQL's `pg_snapshot` has it.
#[derive(Debug, PartialEq)]
pub struct Snapshot {
    /// From here on, nothing had.
    end: u64,
    /// Before it, these had not either.
    running: Vec<u64>,
}

impl Snapshot {
    /// From `xmin:xmax:xip,…`.
    pub fn read(text: &str) -> Option<Self> {
        let mut parts = text.splitn(3, ':').skip(1);
        let end = parts.next()?.parse().ok()?;
        let running = parts.next()?.split(',').filter_map(|one| one.parse().ok()).collect();
        Some(Self { end, running })
    }

    /// Taken back to just after a transaction, for whoever has got no further than that.
    pub fn up_to(self, last: Option<u64>) -> Self {
        let end = last.map_or(self.end, |last| last + 1);
        Self { end, running: self.running.into_iter().filter(|one| *one < end).collect() }
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    pub fn running(&self) -> &[u64] {
        &self.running
    }

    pub fn holds(&self, transaction: u64) -> bool {
        transaction < self.end && !self.running.contains(&transaction)
    }

    /// As `holds`, for a number that lacks its upper half, as those in PostgreSQL's log do: the one nearest to now.
    pub fn holds_short(&self, transaction: u32) -> bool {
        let ahead = transaction.wrapping_sub(self.end as u32) as i32;
        self.end.checked_add_signed(ahead.into()).is_some_and(|whole| self.holds(whole))
    }
}

/// A row of `realtime.messages`, with a payload that is one or the other.
#[derive(FromRow)]
pub struct Stored {
    pub id: Uuid,
    /// The one that wrote it; none before there was a column for it.
    transaction: Option<String>,
    pub topic: String,
    pub private: bool,
    event: String,
    payload: Option<String>,
    binary_payload: Option<Vec<u8>>,
}

impl Stored {
    /// From a row that has a moment in `now` beside the message, if there is one.
    pub fn beside(row: &PgRow) -> Result<Option<Self>, sqlx::Error> {
        let id: Option<Uuid> = row.try_get("id")?;
        id.map(|_| Self::from_row(row)).transpose()
    }

    pub fn transaction(&self) -> u64 {
        self.transaction.as_ref().and_then(|text| text.parse().ok()).unwrap_or_default()
    }

    /// Bytes, about, of what each who hears it is sent.
    pub fn size(&self) -> usize {
        let binary = self.binary_payload.as_ref().map_or(0, Vec::len);
        256 + self.payload.as_ref().map_or(binary, String::len)
    }

    /// None when it has no payload, or one that is too long.
    pub fn payload(&self) -> Option<Payload<'_>> {
        let content = match (&self.payload, &self.binary_payload) {
            (Some(json), _) => Content::Json(json),
            (None, Some(bytes)) => Content::Bytes(bytes),
            (None, None) => return None,
        };
        Some(Payload::Broadcast(&self.event, content))
    }
}

/// `$1` is the longest payload to read. Written out, one may be six times as long as PostgreSQL can hold, so its size in
/// memory is looked at first, which is less than five times that of the text.
macro_rules! stored {
    ($rest:literal) => {
        stored!($rest, "")
    };
    ($rest:literal, $more:literal) => {
        concat!(
            "select id, inserted_at, umber_xact::text as transaction, topic, private, event,
               case when pg_column_size(jsonb_build_array(payload)) <= $1 * 8 + 1000 then
                 case when octet_length(payload::text) <= $1 then payload::text end
               end as payload,
               case when octet_length(binary_payload) <= $1 then binary_payload end as binary_payload",
            $more,
            " ",
            $rest
        )
    };
}

pub fn code(error: &sqlx::Error) -> Option<Cow<'_, str>> {
    error.as_database_error()?.code()
}

/// The database did not answer, so nothing is known.
#[derive(Debug)]
pub struct Unavailable;

pub(super) use stored;

/// Whether it is the policies that failed, by a mistake in them; other classes of error are the server's own troubles.
pub fn is_mistake(error: &sqlx::Error) -> bool {
    code(error).is_some_and(|code| ["0A", "21", "22", "23", "42", "P0"].contains(&&code[..2]))
}

impl Database {
    pub fn new(pool: PgPool, max_message_size: usize) -> Self {
        Self { pool, max_message_size: max_message_size as i64, neglected: Arc::default() }
    }

    /// Which of `hear` a caller may hear in a private topic, and whether it may say `speak`. Policies that fail allow
    /// nothing.
    pub async fn allows(
        &self,
        caller: &Caller,
        topic: &str,
        hear: &[&str],
        speak: Option<&str>,
    ) -> Result<(Vec<bool>, bool), Unavailable> {
        match self.ask(caller, topic, hear, speak).await {
            Ok(allowed) => Ok(allowed),
            // No partition takes the rows it is asked with.
            Err(error) if code(&error).as_deref() == Some("23514") => {
                self.neglected.notify_one();
                Err(Unavailable)
            }
            Err(error) if is_mistake(&error) => {
                tracing::warn!(%error, topic, "the policies on realtime.messages failed");
                Ok((vec![false; hear.len()], false))
            }
            Err(error) => {
                tracing::error!(%error, "cannot ask who may use a channel");
                Err(Unavailable)
            }
        }
    }

    /// By looking for rows, and adding one, that nobody else ever sees.
    async fn ask(
        &self,
        caller: &Caller,
        topic: &str,
        hear: &[&str],
        speak: Option<&str>,
    ) -> Result<(Vec<bool>, bool), sqlx::Error> {
        let mut tx = db::begin_as(&self.pool, &Caller::service()).await?;
        let probes: Vec<Uuid> = hear.iter().map(|_| Uuid::new_v4()).collect();
        sqlx::query(
            "insert into realtime.messages (id, topic, extension, inserted_at)
             select id, $1, extension, now() at time zone 'utc'
             from unnest($2::uuid[], $3::text[]) as probe (id, extension)",
        )
        .bind(topic)
        .bind(&probes)
        .bind(hear)
        .execute(&mut *tx)
        .await?;
        db::become_caller(&mut tx, caller).await?;
        sqlx::query(
            "select set_config('realtime.topic', $1, true), set_config('request.headers', '{}', true),
               set_config('request.jwt.claim.sub', $2, true), set_config('request.jwt.claim.role', $3, true)",
        )
        .bind(topic)
        .bind(caller.user_id().unwrap_or_default())
        .bind(&caller.role)
        .execute(&mut *tx)
        .await?;
        let seen: HashSet<Uuid> = sqlx::query_scalar(
            "select id from realtime.messages where id = any($1) and inserted_at = now() at time zone 'utc'",
        )
        .bind(&probes)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect();
        let mut may_speak = false;
        if let Some(extension) = speak {
            let added = sqlx::query(
                "insert into realtime.messages (topic, extension, inserted_at)
                 values ($1, $2, now() at time zone 'utc')",
            )
            .bind(topic)
            .bind(extension)
            .execute(&mut *tx)
            .await;
            may_speak = match added {
                Ok(_) => true,
                Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => false,
                Err(error) => return Err(error),
            };
        }
        tx.rollback().await?;
        Ok((probes.iter().map(|probe| seen.contains(probe)).collect(), may_speak))
    }

    /// As `keep`, for a broadcast that goes out whether or not it is kept.
    pub async fn keep_if_it_can(
        &self,
        topic: &str,
        event: &str,
        content: &Content<'_>,
    ) -> Option<(Uuid, Option<u64>)> {
        let kept = self.keep(topic, event, content).await;
        kept.inspect_err(|error| tracing::warn!(%error, topic, "a broadcast could not be kept"))
            .ok()
    }

    /// Adds a broadcast to a private topic to those that can be replayed, and says under which id and in which transaction.
    async fn keep(
        &self,
        topic: &str,
        event: &str,
        content: &Content<'_>,
    ) -> Result<(Uuid, Option<u64>), sqlx::Error> {
        let (json, bytes) = match content {
            Content::Json(json) => (Some(*json), None),
            Content::Bytes(bytes) => (None, Some(*bytes)),
        };
        let mut tx = db::begin_as(&self.pool, &Caller::service()).await?;
        let (id, transaction): (Uuid, Option<String>) = sqlx::query_as(
            "insert into realtime.messages
               (topic, extension, event, payload, binary_payload, private, skip_broadcast, inserted_at)
             values ($1, 'broadcast', $2, $3::jsonb, $4, true, true, now() at time zone 'utc')
             returning id, umber_xact::text",
        )
        .bind(topic)
        .bind(event)
        .bind(json)
        .bind(bytes)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((id, transaction.and_then(|number| number.parse().ok())))
    }

    /// The last broadcasts to a private topic since a moment, in milliseconds, oldest first, and what had been committed
    /// by then.
    pub async fn replay(
        &self,
        topic: &str,
        since: i64,
        limit: i64,
    ) -> Result<(Vec<Stored>, Option<Snapshot>), sqlx::Error> {
        const PAST: &str = concat!(
            "select now, past.* from (select pg_current_snapshot()::text as now) now left join (",
            stored!(
                "from realtime.messages
                 where topic = $2 and private and extension = 'broadcast' and event is not null
                   and inserted_at >= to_timestamp($3 / 1000.0) at time zone 'utc'
                   and inserted_at < now() at time zone 'utc' + interval '1 minute'
                 order by inserted_at desc limit $4"
            ),
            ") past on true order by inserted_at"
        );
        let mut tx = db::begin_as(&self.pool, &Caller::service()).await?;
        let rows = sqlx::query(PAST)
            .bind(self.max_message_size)
            .bind(topic)
            .bind(since)
            .bind(limit.clamp(1, MAX_REPLAY))
            .fetch_all(&mut *tx)
            .await?;
        let now: String = rows[0].try_get("now")?;
        let messages = rows.iter().filter_map(|row| Stored::beside(row).transpose());
        Ok((messages.collect::<Result<_, _>>()?, Snapshot::read(&now)))
    }

    /// Makes room for the days to come and drops what is old, for as long as the server runs.
    pub async fn tend(self) {
        loop {
            let tended = async {
                let mut tx = db::begin_as(&self.pool, &Caller::service()).await?;
                sqlx::query("select realtime.tend_messages()").execute(&mut *tx).await?;
                tx.commit().await
            };
            let pause = match tended.await {
                Ok(()) => TENDING,
                Err(error) => {
                    tracing::warn!(%error, "cannot tend realtime.messages; is the database migrated?");
                    if code(&error).as_deref() == Some("55P03") { TENDING_LATER } else { RETRY }
                }
            };
            let _ = tokio::time::timeout(pause, self.neglected.notified()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_what_had_been_committed() {
        let snapshot = Snapshot::read("10:20:10,15").unwrap();
        assert_eq!(
            Snapshot::read("10:20:10,15").unwrap().up_to(Some(12)),
            Snapshot { end: 13, running: vec![10] }
        );
        let held: Vec<_> = (8..22).filter(|one| snapshot.holds(*one)).collect();
        assert_eq!(held, [8, 9, 11, 12, 13, 14, 16, 17, 18, 19]);
        assert_eq!(Snapshot::read("7:7:"), Some(Snapshot { end: 7, running: vec![] }));
        assert_eq!(Snapshot::read("7"), None);
        let later = Snapshot::read("4294967290:4294967300:4294967298").unwrap();
        let held: Vec<_> = [1, 2, 3, 4, 5, u32::MAX].map(|one| later.holds_short(one)).into();
        assert_eq!(held, [true, false, true, false, false, true]);
    }
}
