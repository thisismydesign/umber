//! `/graphql/v1`: the exposed schemas as pg_graphql serves them, without the extension.
//!
//! A request runs as its caller, in one transaction. The schema it is answered from is the caller's own: what their
//! role may not reach is not there.

mod catalog;
mod compile;
mod document;
mod introspect;
mod schema;

use std::collections::HashMap;
use std::num::NonZero;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::available_parallelism;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use sqlx::postgres::{PgArguments, PgListener, PgRow};
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, PgConnection, PgPool, Postgres, Row};
use tokio::sync::{Semaphore, oneshot};

use crate::config::Config;
use crate::db::{self, Caller};
use crate::jwt::{Jwt, JwtError};
use catalog::Catalog;
use compile::{Answer, Change, Param, Work};
use document::{Document, Operation};
use schema::Schema;

/// Why there is no answer, or not all of it.
#[derive(Debug)]
pub struct Refusal(String);

impl Refusal {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    fn unknown_field(field: &str, on: &str) -> Self {
        Self(format!("Unknown field {field:?} on type {on}"))
    }

    fn too_long() -> Self {
        Self(format!("The answer is longer than {} MB", MAX_ANSWER / 1_000_000))
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "graphql failed");
        Self("Internal error".into())
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(error: sqlx::Error) -> Self {
        match error.as_database_error() {
            Some(error) => Self(error.message().into()),
            None => Self::internal(error),
        }
    }
}

pub struct Graphql {
    pool: PgPool,
    jwt: Jwt,
    database_url: String,
    schemas: Vec<String>,
    kept: Mutex<Kept>,
    /// Understanding a request keeps a processor busy, so this many do at once, and the rest wait. Large ones have few
    /// places of their own: they take most of the memory, and small ones are not to wait for them.
    places: Arc<Semaphore>,
    large_places: Arc<Semaphore>,
}

/// What the database is to do for a request.
enum Plan {
    Query(compile::Query),
    Mutation(Vec<Change>),
}

/// Why nothing is done.
enum Stop {
    /// Its body is not JSON.
    Unreadable,
    /// It cannot be, whatever the database holds.
    Refused(Refusal),
    Failed(Refusal),
}

impl From<sqlx::Error> for Stop {
    fn from(error: sqlx::Error) -> Self {
        Self::Failed(error.into())
    }
}

/// Schemas by role, as long as somebody asks.
#[derive(Default)]
struct Kept {
    schemas: HashMap<String, Arc<Schema>>,
    asked: Option<Instant>,
    /// Counts what was thrown away, so that what was read before is not kept after.
    edition: u64,
    /// Whether [`Graphql::watch`] runs, and whether it hears of changes yet. Nothing is kept before.
    watched: bool,
    listening: bool,
}

type Shared = State<Arc<Graphql>>;

/// Bytes. An answer is held in memory whole, here and in PostgreSQL.
const MAX_ANSWER: usize = 32_000_000;
/// Bytes of a body past which it is one of the few.
const LARGE: usize = 32_000;
/// Values in a body, each of which takes some eighty bytes however short it is.
const MAX_VALUES: usize = 100_000;
/// Where the database says its schema changed.
const CHANNEL: &str = "pgrst";
/// How long schemas are kept after the last request.
const IDLE: Duration = Duration::from_secs(300);

impl Graphql {
    pub fn new(config: &Config, pool: PgPool, jwt: Jwt) -> Arc<Self> {
        Arc::new(Self {
            pool,
            jwt,
            database_url: config.database_url.to_string(),
            // What is there is GraphQL itself.
            schemas: config
                .schemas
                .iter()
                .filter(|name| *name != "graphql_public")
                .cloned()
                .collect(),
            kept: Mutex::default(),
            places: Arc::new(Semaphore::new(available_parallelism().map_or(1, NonZero::get))),
            large_places: Arc::new(Semaphore::new(2)),
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new().route("/", post(answer)).with_state(self)
    }

    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The caller's schema: a kept one, or one read as them.
    async fn schema(self: &Arc<Self>, caller: &Caller, seen: &Seen) -> Result<Arc<Schema>, Stop> {
        let edition = {
            let mut kept = self.kept();
            kept.asked = Some(Instant::now());
            if let Some(schema) = kept.schemas.get(&caller.role) {
                return Ok(schema.clone());
            }
            if !std::mem::replace(&mut kept.watched, true) {
                // On its own, since whoever asked may leave.
                tokio::spawn(self.clone().watch());
            }
            kept.edition
        };
        let mut tx = db::begin_as(&self.pool, caller).await?;
        seen.prepare(&mut tx, &self.schemas).await?;
        let catalog = Catalog::read(&mut tx, &self.schemas).await.map_err(Stop::Refused)?;
        drop(tx);
        let schema = Arc::new(Schema::new(catalog));
        let mut kept = self.kept();
        if kept.listening && kept.edition == edition {
            kept.schemas.insert(caller.role.clone(), schema.clone());
        }
        Ok(schema)
    }

    /// Throws schemas away when the database's changes, and ends with the last of them when nobody asks.
    async fn watch(self: Arc<Self>) {
        let Ok(mut listener) = listen(&self.database_url).await else {
            self.kept().watched = false;
            return;
        };
        {
            let mut kept = self.kept();
            kept.listening = true;
            // What is being read now may be from before.
            kept.edition += 1;
        }
        loop {
            let changed = tokio::time::timeout(IDLE, listener.try_recv()).await;
            let mut kept = self.kept();
            let idle = kept.asked.is_none_or(|asked| asked.elapsed() >= IDLE);
            // A lost connection may have missed something.
            let over = matches!(changed, Ok(Ok(None) | Err(_))) || (changed.is_err() && idle);
            let stale = over || changed.is_ok();
            kept.schemas.retain(|_, _| !stale);
            kept.edition += u64::from(stale);
            if over {
                kept.watched = false;
                kept.listening = false;
                return;
            }
        }
    }

    /// The answer, in JSON; none to a request that is not.
    async fn run(self: &Arc<Self>, body: Bytes, caller: &Caller, seen: Seen) -> Option<String> {
        let stop = match self.plan(body, caller, &seen).await {
            Ok(plan) => match self.answer(plan, caller, seen).await {
                Ok(answer) => return Some(answer),
                Err(refusal) => Stop::Failed(refusal),
            },
            Err(stop) => stop,
        };
        let answer = match stop {
            Stop::Unreadable => return None,
            Stop::Refused(refusal) => json!({ "errors": [{ "message": refusal.0 }] }),
            Stop::Failed(refusal) => {
                json!({ "data": null, "errors": [{ "message": refusal.0 }] })
            }
        };
        Some(answer.to_string())
    }

    /// Works out what to do on a thread of its own, while nothing of the database's waits.
    async fn plan(
        self: &Arc<Self>,
        body: Bytes,
        caller: &Caller,
        seen: &Seen,
    ) -> Result<Plan, Stop> {
        let schema = self.schema(caller, seen).await?;
        let large = body.len() > LARGE;
        let places = if large { &self.large_places } else { &self.places };
        let place = places.clone().acquire_owned().await.expect("it is never closed");
        let plan = move || {
            // Nobody can end this, so it keeps its place also when whoever asked has left.
            let _place = place;
            plan(&schema, &body)
        };
        if !large {
            let planned = tokio::task::spawn_blocking(plan).await;
            return planned.map_err(|error| Stop::Failed(Refusal::internal(error)))?;
        }
        // Memory freed on one of the runtime's many threads mostly stays that thread's. New ones take over from those
        // that have ended, so what these few leave is used again.
        let (tell, planned) = oneshot::channel();
        let thread = std::thread::Builder::new().name("graphql".into()).spawn(move || {
            let _ = tell.send(plan());
        });
        thread.map_err(|error| Stop::Failed(Refusal::internal(error)))?;
        planned.await.map_err(|error| Stop::Failed(Refusal::internal(error)))?
    }

    /// Fails as a whole, after which nothing has happened.
    async fn answer(&self, plan: Plan, caller: &Caller, seen: Seen) -> Result<String, Refusal> {
        let mut tx = db::begin_as(&self.pool, caller).await?;
        let started = Instant::now();
        let limit = seen.prepare(&mut tx, &self.schemas).await?;
        let mut data: Vec<(String, String)> = vec![];
        let mut errors = vec![];
        match plan {
            Plan::Query(query) => {
                let mut rows: Vec<Option<Json>> = vec![];
                if !query.columns.is_empty() {
                    let columns = query.columns.join(", ");
                    let sql = format!(
                        "with answer (a, n) as materialized (select array[{columns}]::jsonb[], 0::bigint) {MEASURED}"
                    );
                    rows = measured(&bound(&sql, query.params).fetch_one(&mut *tx).await?)?;
                }
                for (key, answer) in query.fields {
                    let value = match answer {
                        Answer::Ready(value) => value,
                        Answer::Row(at) => text_of(rows[at].take()),
                    };
                    data.push((key, value));
                }
                errors = query.refusals;
            }
            Plan::Mutation(changes) => {
                let mut length = 0;
                for change in changes {
                    let value = match change.work {
                        Work::Ready(value) => value,
                        Work::Statement { sql, params, at_most } => {
                            // The time a role has is for the request, not for each of its statements.
                            restrain(&mut tx, limit, started).await?;
                            let sql = format!("{sql} {MEASURED}");
                            let row = bound(&sql, params).fetch_one(&mut *tx).await?;
                            let rows: i64 = row.try_get(2)?;
                            if let Some(at_most) = at_most.filter(|at_most| rows > at_most.rows) {
                                return Err(Refusal::new(at_most.refusal));
                            }
                            text_of(measured(&row)?)
                        }
                    };
                    length += value.len();
                    if length > MAX_ANSWER {
                        return Err(Refusal::too_long());
                    }
                    data.push((change.key, value));
                }
            }
        }
        tx.commit().await?;
        let mut answer = String::from("{\"data\":");
        if data.is_empty() && !errors.is_empty() {
            answer.push_str("null");
        } else {
            // Keys are names, which need no escaping.
            let fields = data.iter().map(|(key, value)| format!("\"{key}\":{value}"));
            answer.push_str(&format!("{{{}}}", fields.collect::<Vec<_>>().join(",")));
        }
        if !errors.is_empty() {
            let errors: Vec<_> =
                errors.into_iter().map(|error| json!({ "message": error.0 })).collect();
            answer.push_str(&format!(",\"errors\":{}", Value::from(errors)));
        }
        answer.push('}');
        Ok(answer)
    }
}

/// About how many values some JSON holds.
fn values_in(json: &[u8]) -> usize {
    let (mut within_text, mut escaped) = (false, false);
    let starts = json.iter().filter(|byte| {
        let ends = **byte == b'"' && !escaped;
        within_text ^= ends;
        escaped = **byte == b'\\' && !escaped;
        !within_text && matches!(byte, b',' | b'[' | b'{')
    });
    starts.count()
}

fn plan(schema: &Schema, body: &[u8]) -> Result<Plan, Stop> {
    if values_in(body) > MAX_VALUES {
        let message = format!("The request holds more than {MAX_VALUES} values");
        return Err(Stop::Refused(Refusal::new(message)));
    }
    let asked = Asked::read(body).ok_or(Stop::Unreadable)?;
    let text =
        asked.query.ok_or_else(|| Stop::Failed(Refusal::new("argument 0 must not be null")))?;
    let nothing = Value::Object(Map::new());
    let variables = if asked.variables.is_null() { &nothing } else { &asked.variables };
    let parsed = document::parse(&text).map_err(Stop::Refused)?;
    let read = Document::read(&parsed, variables, asked.operation.as_deref());
    let (document, operation) = read.map_err(Stop::Refused)?;
    match operation {
        Operation::Query(set) => {
            compile::query(schema, &document, set).map(Plan::Query).map_err(Stop::Refused)
        }
        Operation::Mutation(_) if schema.mutation.is_empty() => {
            Err(Stop::Failed(Refusal::new("Unknown type Mutation")))
        }
        Operation::Mutation(set) => {
            let selected = document.select(&[set], "Mutation").map_err(Stop::Refused)?;
            let changes = compile::mutation(schema, &document, selected);
            changes.map(Plan::Mutation).map_err(Stop::Failed)
        }
    }
}

/// JSON as it came, which nobody here needs to look into.
type Json = sqlx::types::Json<Box<RawValue>>;

/// Ends a statement whose `answer` is what to say and how many rows changed. Says how long it is, and it itself unless
/// that is too long.
const MEASURED: &str =
    "select case when pg_column_size(a) <= 32000000 then a end, pg_column_size(a), n from answer";

fn measured<'r, T>(row: &'r PgRow) -> Result<T, Refusal>
where
    T: sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres>,
{
    match row.try_get::<Option<i32>, _>(1)? {
        Some(length) if length as usize > MAX_ANSWER => Err(Refusal::too_long()),
        _ => Ok(row.try_get(0)?),
    }
}

fn text_of(value: Option<Json>) -> String {
    value.map_or_else(|| "null".into(), |value| value.0.get().into())
}

async fn listen(url: &str) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect(url).await?;
    listener.listen(CHANNEL).await?;
    Ok(listener)
}

fn bound(sql: &str, params: Vec<Param>) -> Query<'static, Postgres, PgArguments> {
    // No two requests need be alike, so there is no use in remembering the statement.
    let query = sqlx::query(AssertSqlSafe(sql.to_owned())).persistent(false);
    params.into_iter().fold(query, |query, param| match param {
        Param::Text(text) => query.bind(text),
        Param::List(items) => query.bind(items),
    })
}

/// Leaves the next statement what is left of `limit`.
async fn restrain(
    db: &mut PgConnection,
    limit: Option<Duration>,
    started: Instant,
) -> Result<(), sqlx::Error> {
    let Some(limit) = limit else { return Ok(()) };
    // None would be no limit at all.
    let left = limit.saturating_sub(started.elapsed()).as_millis().max(1);
    let set = sqlx::query("select pg_catalog.set_config('statement_timeout', $1, true)");
    set.bind(left.to_string()).execute(db).await?;
    Ok(())
}

/// What functions and policies may read about the request.
struct Seen {
    method: Method,
    path: String,
    headers: Value,
}

impl Seen {
    fn new(method: Method, uri: &Uri, headers: &HeaderMap) -> Self {
        let headers = headers.iter().filter_map(|(name, value)| {
            Some((name.as_str().to_owned(), Value::from(value.to_str().ok()?)))
        });
        Self { method, path: uri.path().into(), headers: Value::Object(headers.collect()) }
    }

    /// Settles names on the exposed schemas, and the time limit on the role's own, which `set role` does not bring.
    async fn prepare(
        &self,
        db: &mut PgConnection,
        schemas: &[String],
    ) -> Result<Option<Duration>, sqlx::Error> {
        let milliseconds: i64 = sqlx::query_scalar(
            "with role as (
               select substr(setting, length('statement_timeout=') + 1) as timeout
               from pg_catalog.pg_roles, unnest(rolconfig) setting
               where rolname = current_user and setting like 'statement_timeout=%'
             ), settled as materialized (
               select pg_catalog.set_config('search_path', $1, true), pg_catalog.set_config('request.method', $2, true),
                 pg_catalog.set_config('request.path', $3, true), pg_catalog.set_config('request.headers', $4, true),
                 pg_catalog.set_config('statement_timeout', coalesce((select timeout from role), current_setting('statement_timeout')), true)
             )
             select (extract(epoch from current_setting('statement_timeout')::interval) * 1000)::bigint
             from settled",
        )
        .bind(search_path(schemas))
        .bind(self.method.as_str())
        .bind(&self.path)
        .bind(self.headers.to_string())
        .fetch_one(db)
        .await?;
        Ok(u64::try_from(milliseconds).ok().filter(|limit| *limit > 0).map(Duration::from_millis))
    }
}

fn search_path(schemas: &[String]) -> String {
    let quoted = schemas.iter().map(String::as_str).chain(["extensions"]);
    let quoted = quoted.map(|name| format!("\"{}\"", name.replace('"', "\"\"")));
    quoted.collect::<Vec<_>>().join(", ")
}

/// A request's body.
struct Asked {
    query: Option<String>,
    variables: Value,
    operation: Option<String>,
}

impl Asked {
    fn read(body: &[u8]) -> Option<Self> {
        let mut body: Value = serde_json::from_slice(body).ok()?;
        let body = body.as_object_mut()?;
        let mut take = |name: &str| body.get_mut(name).map(Value::take).unwrap_or_default();
        let text = |value: Value| value.as_str().map(str::to_owned);
        Some(Self {
            query: text(take("query")),
            variables: take("variables"),
            operation: text(take("operationName")),
        })
    }
}

async fn answer(
    State(graphql): Shared,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let refuse = |status, code, message| {
        let body = json!({ "code": code, "details": null, "hint": null, "message": message });
        (status, axum::Json(body)).into_response()
    };
    let token = headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok());
    let token = token.and_then(|value| value.strip_prefix("Bearer ")).unwrap_or_default();
    let caller = match graphql.jwt.verify(token) {
        Ok(claims) => Caller::from_claims(claims),
        Err(JwtError::Expired) => {
            return refuse(StatusCode::UNAUTHORIZED, "PGRST303", "JWT expired");
        }
        Err(_) => {
            let message = "JWT cryptographic operation failed";
            return refuse(StatusCode::UNAUTHORIZED, "PGRST301", message);
        }
    };
    let seen = Seen::new(method, &uri, &headers);
    let kind = [(header::CONTENT_TYPE, "application/json; charset=utf-8")];
    match graphql.run(body, &caller, seen).await {
        Some(answer) => (kind, answer).into_response(),
        None => refuse(StatusCode::BAD_REQUEST, "PGRST102", "Empty or invalid json"),
    }
}

/// `supabase.schema("graphql_public").rpc("graphql", …)` is another way to ask.
pub async fn over_rpc(State(graphql): Shared, request: Request, next: Next) -> Response {
    let profile = request.headers().get("content-profile").map(HeaderValue::as_bytes);
    let here = request.uri().path() == "/rpc/graphql"
        && request.method() == Method::POST
        && profile == Some(b"graphql_public");
    if !here {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(body) => answer(State(graphql), parts.method, parts.uri, parts.headers, body).await,
        Err(_) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    }
}

/// As much as axum takes elsewhere.
const MAX_BODY: usize = 2 * 1024 * 1024;
