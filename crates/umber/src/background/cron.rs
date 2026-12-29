//! Runs scheduled jobs when they are due. The database says which there are and when; one server takes each run.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, NaiveDate, TimeDelta, Utc};
use serde::Deserialize;
use sqlx::postgres::PgDatabaseError;
use sqlx::types::Json;
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, Row};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use super::{Stopping, asked_to_stop, finish, is_absent, wait};
use crate::db::Login;

/// Each takes a connection of its own.
const AT_ONCE: usize = 8;
const RETRY: Duration = Duration::from_secs(1);
/// How long a run that is due waits for a connection.
const PATIENCE: Duration = Duration::from_secs(30);
/// How long to go by this machine's clock before asking for the database's again.
const TRUST: Duration = Duration::from_secs(3600);
/// Runs a machine slept through for longer than this are left out.
const MISSED: TimeDelta = TimeDelta::minutes(1);
/// Bytes of each part of what a job failed with.
const MAX_SAID: usize = 64 * 1024;
/// The rarest day there is: a 29th of February, eight years after the last around some centuries.
const RAREST: usize = 8 * 366;

pub struct Cron {
    pool: PgPool,
    login: Login,
    places: Arc<Semaphore>,
}

/// When a job is due, as `cron._times` has it.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(untagged)]
enum Times {
    Seconds {
        every: i64,
    },
    /// It was due as PostgreSQL started.
    Once {
        once: DateTime<Utc>,
    },
    Calendar(Calendar),
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
struct Calendar {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    days: Vec<u32>,
    months: Vec<u32>,
    /// Sunday is 0, and 7.
    weekdays: Vec<u32>,
    last_day: bool,
    /// The day of the month and that of the week have to agree.
    both: bool,
}

impl Times {
    fn first(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self {
            Self::Once { once } => Some(*once),
            _ => self.after(now),
        }
    }

    fn after(&self, time: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self {
            Self::Once { .. } => None,
            // The same seconds on every server.
            Self::Seconds { every } => {
                DateTime::from_timestamp((time.timestamp().div_euclid(*every) + 1) * every, 0)
            }
            Self::Calendar(calendar) => calendar.after(time),
        }
    }
}

impl Calendar {
    fn after(&self, time: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let days = time.date_naive().iter_days().take(RAREST).filter(|day| self.has(*day));
        let mut firsts = days.filter_map(|day| {
            let hours = self.hours.iter().flat_map(|hour| {
                self.minutes.iter().filter_map(|minute| day.and_hms_opt(*hour, *minute, 0))
            });
            hours.map(|it| it.and_utc()).filter(|it| *it > time).min()
        });
        firsts.next()
    }

    fn has(&self, day: NaiveDate) -> bool {
        let last = day.succ_opt().is_some_and(|next| next.month() != day.month());
        let of_month = self.days.contains(&day.day()) || self.last_day && last;
        let weekday = day.weekday().num_days_from_sunday();
        let of_week = self.weekdays.iter().any(|it| it % 7 == weekday);
        let fits = if self.both { of_month && of_week } else { of_month || of_week };
        fits && self.months.contains(&day.month())
    }
}

struct Job {
    id: i64,
    times: Times,
    next: Option<DateTime<Utc>>,
}

/// What is to come, by the database's clock.
struct Plan {
    jobs: Vec<Job>,
    said: DateTime<Utc>,
    at: Instant,
}

impl Plan {
    fn now(&self) -> DateTime<Utc> {
        self.said + self.at.elapsed()
    }

    /// Without a job there is nothing to wait for.
    fn wait(&self) -> Option<Duration> {
        let next = self.jobs.iter().filter_map(|job| job.next).min()?;
        Some((next - self.now()).to_std().unwrap_or_default().min(TRUST))
    }

    fn due(&mut self) -> Vec<(i64, DateTime<Utc>)> {
        let now = self.now();
        let due = self.jobs.iter_mut().filter_map(|job| {
            let due = job.next.filter(|next| *next <= now)?;
            job.next = job.times.after(due.max(now - MISSED));
            Some((job.id, due))
        });
        due.collect()
    }
}

/// Runs under way, and for each the time it came due again meanwhile.
#[derive(Default)]
struct Runs {
    tasks: JoinSet<i64>,
    again: HashMap<i64, Option<DateTime<Utc>>>,
}

impl Cron {
    pub fn new(pool: PgPool, login: Login) -> Self {
        Self { pool, login, places: Arc::new(Semaphore::new(AT_ONCE)) }
    }

    pub async fn work(self, changed: Arc<Notify>, mut stopping: Stopping) {
        let mut runs = Runs::default();
        let mut plan = None::<Plan>;
        loop {
            tokio::select! {
                () = changed.notified() => {
                    match self.read(plan.as_ref()).await {
                        Ok(read) => plan = Some(read),
                        Err(error) if is_absent(&error) => plan = None,
                        Err(error) => {
                            tracing::warn!(%error, "cannot read the scheduled jobs; trying again");
                            tokio::time::sleep(RETRY).await;
                            changed.notify_one();
                        }
                    }
                }
                () = wait(plan.as_ref().and_then(Plan::wait)) => {
                    let due = plan.as_mut().map(Plan::due).unwrap_or_default();
                    due.into_iter().for_each(|(job, due)| self.start(&mut runs, job, due));
                    let old = plan.as_ref().is_some_and(|plan| plan.at.elapsed() >= TRUST);
                    old.then(|| changed.notify_one());
                }
                Some(Ok(job)) = runs.tasks.join_next() => {
                    if let Some(Some(due)) = runs.again.remove(&job) {
                        self.start(&mut runs, job, due);
                    }
                }
                () = asked_to_stop(&mut stopping) => break,
            }
        }
        self.places.close();
        finish(runs.tasks).await;
    }

    async fn read(&self, before: Option<&Plan>) -> Result<Plan, sqlx::Error> {
        type Row = (DateTime<Utc>, Option<i64>, Option<Json<Times>>);
        let rows: Vec<Row> =
            sqlx::query_as("select * from umber.cron_jobs()").fetch_all(&self.pool).await?;
        let at = Instant::now();
        let said = rows.first().map_or_else(Utc::now, |(now, ..)| *now);
        let before = before.map_or(&[][..], |plan| &plan.jobs);
        let jobs = rows.into_iter().filter_map(|(_, id, times)| {
            let (id, Json(times)) = (id?, times?);
            let same = before.iter().find(|job| job.id == id && job.times == times);
            Some(Job { id, next: next(same, &times, said), times })
        });
        Ok(Plan { jobs: jobs.collect(), said, at })
    }

    /// A job never runs beside itself; what comes due meanwhile follows, once.
    fn start(&self, runs: &mut Runs, job: i64, due: DateTime<Utc>) {
        if let Some(again) = runs.again.get_mut(&job) {
            *again = Some(due);
            return;
        }
        runs.again.insert(job, None);
        let (places, pool, login) = (self.places.clone(), self.pool.clone(), self.login.clone());
        runs.tasks.spawn(async move {
            // Nor for longer than the server is to go on.
            let connecting = |for_: Duration| for_ < PATIENCE && !places.is_closed();
            if let Ok(_place) = places.acquire().await
                && let Err(error) = run(&pool, &login, job, due, connecting).await
            {
                tracing::error!(job, %error, "a scheduled job did not run to its end");
            }
            job
        });
    }
}

/// Jobs that stay as they were keep the time they are next due, which may be this very moment. But never one later than
/// it should be, as after a clock that was ahead.
fn next(same: Option<&Job>, times: &Times, said: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let fresh = times.first(said);
    match (same, times) {
        // What is to run once is there for as long as nobody has begun to run it.
        (None, _) | (_, Times::Once { .. }) => fresh,
        (Some(job), _) => job.next.min(fresh),
    }
}

/// A run this server has, how long it may take, and how its command begins, for summing it up.
#[derive(sqlx::FromRow)]
struct Claimed {
    run: i64,
    patience: String,
    word: String,
    several: bool,
}

/// Has a job run on a connection of its own. Whatever that leaves behind is somebody else's, and may lie in wait for
/// what is said next on it: so nothing is, and what became of the run is written down over another.
async fn run(
    pool: &PgPool,
    login: &Login,
    job: i64,
    due: DateTime<Utc>,
    connecting: impl Fn(Duration) -> bool,
) -> Result<(), sqlx::Error> {
    // Before it takes the run, which another server might get to do otherwise.
    let mut connection = match connect(login, &connecting).await {
        Ok(connection) => connection,
        Err(error) => {
            sqlx::query("select umber.cron_miss($1, $2, $3)")
                .bind(job)
                .bind(due)
                .bind(format!("no connection: {error}"))
                .execute(pool)
                .await?;
            return Err(error);
        }
    };
    if !connecting(Duration::ZERO) {
        return connection.close().await;
    }
    let pid: i32 =
        sqlx::query_scalar("select pg_catalog.pg_backend_pid()").fetch_one(&mut connection).await?;
    let since = Instant::now();
    let claimed: Option<Claimed> = loop {
        let claimed = sqlx::query_as("select * from umber.cron_claim($1, $2, $3)")
            .bind(job)
            .bind(due)
            .bind(pid)
            .fetch_optional(pool)
            .await;
        match claimed {
            Err(_) if connecting(since.elapsed()) => tokio::time::sleep(RETRY).await,
            claimed => break claimed?,
        }
    };
    let Some(claimed) = claimed else { return connection.close().await };
    let (status, message) = match perform(&mut connection, &claimed).await {
        Ok(rows) => ("succeeded", outcome(&claimed.word, claimed.several, rows)),
        Err(error) => match error.as_database_error() {
            Some(said) => ("failed", explained(said.downcast_ref())),
            None => ("failed", format!("nobody knows whether it was done: {error}")),
        },
    };
    // The connection stays until then, or another server would take the run for lost.
    record(pool, claimed.run, status, &message).await?;
    connection.close_hard().await
}

/// Tries for as long as it is told to, as when the database starts again or has no place left.
async fn connect(
    login: &Login,
    connecting: impl Fn(Duration) -> bool,
) -> Result<PgConnection, sqlx::Error> {
    let since = Instant::now();
    loop {
        match login.connect().await {
            Err(_) if connecting(since.elapsed()) => tokio::time::sleep(RETRY).await,
            tried => return tried,
        }
    }
}

/// Everything from the first word to the commit goes out as one message, which PostgreSQL has read to its end before
/// the job begins. Says to how many rows the job did something.
async fn perform(connection: &mut PgConnection, claimed: &Claimed) -> Result<i64, sqlx::Error> {
    // The limits for requests are not meant for jobs.
    sqlx::query(
        "select pg_catalog.set_config('statement_timeout', $1, false),
           pg_catalog.set_config('lock_timeout', '0', false)",
    )
    .bind(&claimed.patience)
    .execute(&mut *connection)
    .await?;
    // Read-only at the end, since what the job left for the commit runs as this login, which could otherwise change
    // its own password.
    let message =
        format!("begin; select umber.cron_run({}); set transaction read only; commit", claimed.run);
    let rows = sqlx::raw_sql(AssertSqlSafe(message)).fetch_all(connection).await?;
    let [row] = &rows[..] else { return Err(sqlx::Error::RowNotFound) };
    row.try_get(0)
}

/// Again for a while, since the job is done and only this server knows.
async fn record(pool: &PgPool, run: i64, status: &str, message: &str) -> Result<(), sqlx::Error> {
    let since = Instant::now();
    loop {
        let recorded = sqlx::query("select umber.cron_end($1, $2, $3)")
            .bind(run)
            .bind(status)
            .bind(message)
            .execute(pool)
            .await;
        match recorded {
            Err(_) if since.elapsed() < PATIENCE => tokio::time::sleep(RETRY).await,
            recorded => return recorded.map(drop),
        }
    }
}

/// As pg_cron keeps it, but for what is too long: a job may say anything.
fn explained(error: &PgDatabaseError) -> String {
    let cut = |text: &'_ str| text[..text.floor_char_boundary(MAX_SAID)].to_owned();
    let context = cut(error.r#where().unwrap_or_default());
    let context = context.lines();
    // The last are what calls each job, which says nothing to anybody.
    let context: Vec<_> = context.filter(|line| !line.contains(" umber.cron_")).collect();
    let context = context.join("\n");
    let more = [("DETAIL", error.detail()), ("HINT", error.hint()), ("CONTEXT", Some(&*context))];
    let more =
        more.iter().filter_map(|(name, text)| Some((name, text.filter(|it| !it.is_empty())?)));
    let more: String = more.map(|(name, text)| format!("{name}:  {}\n", cut(text))).collect();
    // Its last job went after `cron_run` had looked.
    let gone = error.message().starts_with("function umber.cron_as_");
    let message =
        if gone { "the job or its owner was changed as it began" } else { error.message() };
    format!("ERROR:  {}\n{more}", cut(message))
}

/// As PostgreSQL sums a statement up.
fn outcome(word: &str, several: bool, rows: i64) -> String {
    match word {
        "INSERT" if !several => format!("INSERT 0 {rows}"),
        "UPDATE" | "DELETE" | "MERGE" if !several => format!("{word} {rows}"),
        "" | "SELECT" | "WITH" | "VALUES" | "TABLE" => rows_of(rows),
        _ if several => rows_of(rows),
        _ => word.into(),
    }
}

fn rows_of(rows: i64) -> String {
    if rows == 1 { "1 row".into() } else { format!("{rows} rows") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(url: &str) -> Login {
        Login { options: url.parse().unwrap(), vault_keys: String::new() }
    }

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    fn calendar(days: &[u32], months: &[u32], weekdays: &[u32], both: bool) -> Calendar {
        let [days, months, weekdays] = [days, months, weekdays].map(<[u32]>::to_vec);
        let (minutes, hours) = (vec![30, 0], vec![4, 20]);
        Calendar { minutes, hours, days, months, weekdays, last_day: false, both }
    }

    #[tokio::test]
    async fn writes_down_a_run_without_a_connection() {
        let database = umber_testing::Database::ready().await;
        database.run("select cron.schedule('a', '@yearly', 'select 1')").await;
        let id = database.scalar("select jobid from cron.job").await.as_i64().unwrap();
        let pool = crate::db::pool(database.service_url.as_str(), 1, &Default::default()).unwrap();
        let nowhere = login("postgres://nobody@127.0.0.1:1/none");
        for _ in 0..2 {
            let due = at("2026-12-25T00:00:00Z");
            assert!(run(&pool, &nowhere, id, due, |_| false).await.is_err());
        }
        // Of a server that is to stop, nor does it begin.
        let there = login(database.service_url.as_str());
        run(&pool, &there, id, at("2026-12-26T00:00:00Z"), |_| false).await.unwrap();
        // Once, however many servers try.
        let written =
            "select jsonb_agg(jsonb_build_array(status, start_time = '2026-12-25T00:00:00Z',
             starts_with(return_message, 'no connection: ')))
           from cron.job_run_details";
        assert_eq!(database.scalar(written).await, serde_json::json!([["failed", true, true]]));
        let left = "select count(*) from umber.cron_running";
        assert_eq!(database.scalar(left).await, serde_json::json!(0));
    }

    #[tokio::test]
    async fn waits_for_no_connection_once_it_is_to_stop() {
        let database = umber_testing::Database::ready().await;
        database.run("select cron.schedule('a', '@yearly', 'select 1')").await;
        let id = database.scalar("select jobid from cron.job").await.as_i64().unwrap();
        let pool = crate::db::pool(database.service_url.as_str(), 1, &Default::default()).unwrap();
        let cron = Cron::new(pool, login("postgres://nobody@127.0.0.1:1/none"));
        let mut runs = Runs::default();
        cron.start(&mut runs, id, at("2026-12-25T00:00:00Z"));
        // It has its place, and tries.
        while cron.places.available_permits() == AT_ONCE {
            tokio::task::yield_now().await;
        }
        cron.places.close();
        let since = Instant::now();
        assert_eq!(runs.tasks.join_next().await.unwrap().unwrap(), id);
        assert!(since.elapsed() < PATIENCE / 2);
        let written = "select return_message from cron.job_run_details";
        let written = database.scalar(written).await.to_string();
        assert!(written.contains("no connection: "), "{written}");
    }

    #[tokio::test]
    async fn takes_its_run_once_it_can() {
        let database = umber_testing::Database::ready().await;
        database
            .run(
                "select cron.schedule('a', '@reboot', 'select 1');
                 revoke execute on function umber.cron_claim from service_role, authenticator;",
            )
            .await;
        let id = database.scalar("select jobid from cron.job").await.as_i64().unwrap();
        let pool = crate::db::pool(database.service_url.as_str(), 1, &Default::default()).unwrap();
        let mut own = database.service_url.clone();
        own.set_username(crate::bootstrap::CRON_ROLE).unwrap();
        let cron = Cron::new(pool, login(own.as_str()));
        let mut runs = Runs::default();
        cron.start(&mut runs, id, at("2026-12-25T00:00:00Z"));
        let refused = tokio::time::timeout(RETRY / 2, runs.tasks.join_next()).await;
        assert!(refused.is_err());
        let grant = "grant execute on function umber.cron_claim to service_role, authenticator";
        database.run(grant).await;
        assert_eq!(runs.tasks.join_next().await.unwrap().unwrap(), id);
        let written = "select jsonb_agg(status) from cron.job_run_details";
        assert_eq!(database.scalar(written).await, serde_json::json!(["succeeded"]));
    }

    /// Whatever became of the job, the server says so, and goes on trying to.
    #[tokio::test]
    async fn writes_down_a_run_whose_connection_was_cut() {
        let database = umber_testing::Database::ready().await;
        database
            .run(
                "select cron.schedule('a', '@yearly', 'select pg_sleep(600)');
                 create sequence public.tries;
                 create function public.refuse() returns trigger language plpgsql security definer as $$ begin
                   if nextval('public.tries') = 1 then raise 'not now'; end if;
                   return new;
                 end $$;
                 create trigger refuse before update on cron.job_run_details
                   for each row execute function public.refuse();",
            )
            .await;
        let id = database.scalar("select jobid from cron.job").await.as_i64().unwrap();
        let pool = crate::db::pool(database.service_url.as_str(), 1, &Default::default()).unwrap();
        // Between the server and the database, until it is dropped.
        let between = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut through = database.service_url.clone();
        through.set_username(crate::bootstrap::CRON_ROLE).unwrap();
        through.set_port(Some(between.local_addr().unwrap().port())).unwrap();
        let there = database.service_url.socket_addrs(|| Some(5432)).unwrap();
        let begun = async {
            let running = "select count(*) from cron.job_run_details";
            let none = serde_json::json!(0);
            umber_testing::until(async || database.scalar(running).await != none).await;
        };
        let cut = async {
            let (mut here, _) = between.accept().await.unwrap();
            let mut there = tokio::net::TcpStream::connect(&there[..]).await.unwrap();
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut here, &mut there) => {}
                () = begun => {}
            }
            drop((here, there));
            // PostgreSQL has not noticed, and the run is not over before the job is.
            database.run("select pg_terminate_backend(pid) from umber.cron_running").await;
        };
        let through = login(through.as_str());
        let due = at("2026-12-25T00:00:00Z");
        let (_, ()) = tokio::join!(run(&pool, &through, id, due, |_| true), cut);
        let written = "select jsonb_build_array(status, return_message, nextval('public.tries'))
            from cron.job_run_details";
        let written = database.scalar(written).await;
        assert_eq!((&written[0], &written[2]), (&"failed".into(), &3.into()), "{written}");
        assert!(written[1].to_string().contains("nobody knows whether it was done"), "{written}");
    }

    #[test]
    fn finds_the_next_time() {
        let every: Vec<u32> = (0..32).collect();
        let daily = calendar(&every, &every, &every, true);
        for (now, next) in [
            ("2026-12-31T03:59:59Z", "2026-12-31T04:00:00Z"),
            ("2026-12-31T04:00:00Z", "2026-12-31T04:30:00Z"),
            ("2026-12-31T04:30:00.5Z", "2026-12-31T20:00:00Z"),
            ("2026-12-31T20:30:00Z", "2027-01-01T04:00:00Z"),
        ] {
            assert_eq!(daily.after(at(now)), Some(at(next)), "{now}");
        }
        let now = at("2026-12-25T00:00:00Z");
        let next =
            |calendar: Calendar| calendar.after(now).map(|time| time.date_naive().to_string());
        let next = |it| next(it).unwrap_or_default();
        assert_eq!(next(calendar(&[1], &every, &every, true)), "2027-01-01");
        assert_eq!(next(calendar(&every, &every, &[7], true)), "2026-12-27");
        // A Friday the 13th, and any Friday or 13th.
        assert_eq!(next(calendar(&[13], &every, &[5], true)), "2027-08-13");
        assert_eq!(next(calendar(&[13], &every, &[0], false)), "2026-12-27");
        assert_eq!(next(calendar(&[29], &[2], &every, true)), "2028-02-29");
        assert_eq!(next(calendar(&[31], &[2], &every, true)), "");
        let last = Calendar { last_day: true, ..calendar(&[], &[2, 4], &every, true) };
        assert_eq!(next(last), "2027-02-28");
        let once = Times::Once { once: now };
        let tried = Job { id: 1, next: None, times: once.clone() };
        assert_eq!(super::next(Some(&tried), &once, now), Some(now));
        let seconds = Times::Seconds { every: 25 };
        assert_eq!(seconds.after(at("1970-01-01T00:00:50Z")), Some(at("1970-01-01T00:01:15Z")));
    }

    #[test]
    fn leaves_out_what_it_slept_through() {
        let said = at("2026-12-25T00:00:00Z");
        let job = |id, times: Times| Job { id, next: times.after(said), times };
        let every: Vec<u32> = (0..32).collect();
        let jobs = vec![
            job(1, Times::Seconds { every: 10 }),
            job(2, Times::Calendar(calendar(&every, &every, &every, true))),
        ];
        let mut plan = Plan { jobs, said, at: Instant::now() };
        assert!(plan.wait().unwrap() <= Duration::from_secs(10));
        assert_eq!(plan.due(), []);
        plan.said += TimeDelta::hours(1);
        assert_eq!(plan.wait(), Some(Duration::ZERO));
        assert_eq!(plan.due(), [(1, at("2026-12-25T00:00:10Z"))]);
        let next = plan.jobs[0].next.unwrap();
        assert!(next > at("2026-12-25T00:59:00Z") && next < at("2026-12-25T00:59:30Z"), "{next}");
        plan.jobs.remove(0);
        assert_eq!(plan.wait(), Some(TRUST));
        plan.jobs.clear();
        assert_eq!(plan.wait(), None);
    }

    #[test]
    fn keeps_no_time_from_a_clock_that_was_ahead() {
        let said = at("2026-12-25T00:00:00Z");
        let times = Times::Seconds { every: 60 };
        let job = |next: &str| Job { id: 1, times: times.clone(), next: Some(at(next)) };
        let (due, soon) = ("2026-12-24T23:59:00Z", "2026-12-25T00:01:00Z");
        assert_eq!(next(None, &times, said), Some(at(soon)));
        assert_eq!(next(Some(&job(due)), &times, said), Some(at(due)));
        assert_eq!(next(Some(&job("2026-12-26T00:01:00Z")), &times, said), Some(at(soon)));
    }

    #[test]
    fn sums_up_as_postgresql_does() {
        for (word, several, rows, said) in [
            ("SELECT", false, 1, "1 row"),
            ("WITH", false, 0, "0 rows"),
            ("", false, 0, "0 rows"),
            ("INSERT", false, 2, "INSERT 0 2"),
            ("DELETE", false, 3, "DELETE 3"),
            ("DO", false, 0, "DO"),
            ("CALL", false, 0, "CALL"),
            ("INSERT", true, 1, "1 row"),
        ] {
            assert_eq!(outcome(word, several, rows), said, "{word}");
        }
    }
}
