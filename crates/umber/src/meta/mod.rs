//! The database described, and changed, over HTTP: what postgres-meta does for Supabase.
//!
//! Without a login of its own it reads what `service_role` may see, and changes nothing. SQL that a request brings is
//! never logged.

mod kinds;
mod query;
mod types;

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::types::Json;
use sqlx::{AssertSqlSafe, ConnectOptions, PgConnection, PgPool, Postgres, Transaction};

use crate::config::Config;
use crate::db::{self, Caller};
use kinds::{COLUMNS, Change, KINDS, Kind, LISTS, OBJECTS, VERSION};

pub use types::Language;

/// What `supabase gen types` writes about `schemas`.
pub async fn types(
    admin_url: &str,
    language: Language,
    schemas: &[String],
) -> Result<String, sqlx::Error> {
    let options = admin_url.parse::<PgConnectOptions>()?.disable_statement_logging();
    let mut db: PgConnection = options.connect().await?;
    let options =
        types::Options { schemas: schemas.to_vec(), one_to_one: true, ..Default::default() };
    types::write(&mut db, language, &options).await
}

pub struct Meta {
    pool: PgPool,
    /// Whose rights whoever has a secret key gets.
    login: Option<PgPool>,
}

/// For one request.
struct Asker {
    meta: Arc<Meta>,
    /// What its sessions are called in `pg_stat_activity`.
    name: Option<String>,
}

impl FromRequestParts<Arc<Meta>> for Asker {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        meta: &Arc<Meta>,
    ) -> Result<Self, Self::Rejection> {
        let name = parts.headers.get("x-pg-application-name").filter(|name| !name.is_empty());
        let name = name.map(|name| String::from_utf8_lossy(name.as_bytes()).into_owned());
        Ok(Self { meta: meta.clone(), name })
    }
}

impl Asker {
    async fn named(
        &self,
        mut tx: Transaction<'static, Postgres>,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        if let Some(name) = &self.name {
            let set = sqlx::query("select set_config('application_name', $1, true)");
            set.bind(name).execute(&mut *tx).await?;
        }
        Ok(tx)
    }

    /// As the login when there is one, and as `service_role` when not.
    async fn read(&self) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        self.named(match &self.meta.login {
            Some(login) => login.begin().await?,
            None => db::begin_as(&self.meta.pool, &Caller::service()).await?,
        })
        .await
    }

    async fn write(&self) -> Result<Transaction<'static, Postgres>, Refusal> {
        Ok(self.named(self.meta.login()?.begin().await?).await?)
    }
}

/// Bytes, as postgres-meta has it.
const MAX_BODY: usize = 3 * 1024 * 1024;
/// How many requests may use the login at once.
const MAX_LOGINS: u32 = 5;
/// Seconds, as postgres-meta has it.
const TIMEOUT: u32 = 55;

/// How long a request waits for one of [`MAX_LOGINS`].
const PATIENCE: Duration = Duration::from_secs(5);

const NO_LOGIN: &str = "SQL and changes to the schema are off: UMBER_META_DATABASE_URL is not set";

/// What went wrong, as postgres-meta says it.
struct Refusal(StatusCode, String);

impl Refusal {
    fn new(message: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, message.into())
    }

    fn missing(message: String) -> Self {
        Self(StatusCode::NOT_FOUND, message)
    }

    fn unsupported(what: &str) -> Self {
        Self(StatusCode::NOT_IMPLEMENTED, format!("{what} is not supported"))
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(error: sqlx::Error) -> Self {
        if matches!(error, sqlx::Error::PoolTimedOut) {
            let message = "The database is busy, or away";
            return Self(StatusCode::SERVICE_UNAVAILABLE, message.into());
        }
        match error.as_database_error() {
            Some(error) => Self::new(error.message()),
            None => {
                tracing::error!(%error, "the database could not be described");
                Self(StatusCode::INTERNAL_SERVER_ERROR, "Internal error".into())
            }
        }
    }
}

impl From<QueryRejection> for Refusal {
    fn from(rejection: QueryRejection) -> Self {
        Self::new(rejection.body_text())
    }
}

impl From<JsonRejection> for Refusal {
    fn from(rejection: JsonRejection) -> Self {
        Self(rejection.status(), rejection.body_text())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (self.0, axum::Json(json!({ "error": self.1 }))).into_response()
    }
}

type Answer = Result<Response, Refusal>;

/// JSON that PostgreSQL wrote.
fn written(text: String) -> Response {
    ([(header::CONTENT_TYPE, "application/json; charset=utf-8")], text).into_response()
}

/// What a list may ask for.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Asked {
    included_schemas: Option<String>,
    excluded_schemas: Option<String>,
    include_system_schemas: bool,
    include_default_roles: bool,
    include_array_types: bool,
    include_columns: Option<bool>,
    limit: Option<i64>,
    offset: Option<i64>,
    cascade: bool,
    detect_one_to_one_relationships: bool,
    postgrest_version: Option<String>,
    access_control: Option<String>,
}

fn names(list: Option<&String>) -> Vec<String> {
    let names = list.into_iter().flat_map(|list| list.split(','));
    names.map(|name| name.trim().to_owned()).filter(|name| !name.is_empty()).collect()
}

impl Meta {
    pub fn new(config: &Config, pool: PgPool) -> Result<Arc<Self>, sqlx::Error> {
        let login = config.meta_database_url.as_ref().map(|url| {
            let options = db::options(url.as_str())?;
            let options = options.options([
                ("statement_timeout", format!("{TIMEOUT}s").as_str()),
                // What SQL warns of would go to this server's log.
                ("client_min_messages", "error"),
            ]);
            let keys: Arc<str> = config.encryption_keys.for_vault().into();
            let pool = PgPoolOptions::new()
                .after_connect(move |connection, _| {
                    let keys = keys.clone();
                    Box::pin(async move { db::open_vault(connection, &keys).await })
                })
                .max_connections(MAX_LOGINS)
                .acquire_timeout(PATIENCE)
                .idle_timeout(Duration::from_secs(60));
            Ok::<_, sqlx::Error>(pool.connect_lazy_with(options))
        });
        Ok(Arc::new(Self { pool, login: login.transpose()? }))
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/config/version", get(version))
            .route("/generators/{language}", get(generate))
            .route("/query", post(query::run))
            .route(
                "/query/{action}",
                post(async |Path(action): Path<String>| {
                    Refusal::unsupported(&format!("/pg/query/{action}"))
                }),
            )
            .route("/{kind}", get(list).post(create).delete(revoke))
            .route("/{kind}/{key}", get(one).patch(update).delete(remove))
            .fallback(async || no_route())
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .layer(axum::middleware::from_fn(here))
            .with_state(self)
    }

    fn login(&self) -> Result<&PgPool, Refusal> {
        self.login.as_ref().ok_or_else(|| Refusal(StatusCode::NOT_IMPLEMENTED, NO_LOGIN.into()))
    }
}

/// Another database than this server's is not its to describe.
async fn here(request: Request, next: axum::middleware::Next) -> Response {
    let header = "x-connection-encrypted";
    if request.headers().contains_key(header) {
        return Refusal::unsupported(header).into_response();
    }
    next.run(request).await
}

fn no_route() -> Refusal {
    Refusal::missing("Not found".into())
}

fn kind(path: &str) -> Result<&'static Kind, Refusal> {
    KINDS.iter().find(|kind| kind.path == path).ok_or_else(no_route)
}

/// Selects the rows `r` of a kind, with their columns if they have them.
fn rows(kind: &Kind, columns: bool, condition: &str) -> AssertSqlSafe<String> {
    let mut rows = format!("({}) r", kind.all);
    if kind.columned.is_some() && columns {
        rows = format!(
            "(select r.*, coalesce(c.columns, '[]') as columns from {rows} left join (
               select c.table_id, json_agg(row_to_json(c) order by c.ordinal_position) as columns
               from ({COLUMNS}) c group by c.table_id
             ) c on c.table_id = r.id) r"
        );
    }
    let order = kind.order;
    AssertSqlSafe(format!(
        "select row_to_json(r)::text from {rows} where {condition} order by {order}"
    ))
}

async fn list(
    asker: Asker,
    Path(path): Path<String>,
    query: Result<Query<Asked>, QueryRejection>,
) -> Answer {
    let (kind, Query(asked)) = (kind(&path)?, query?);
    let mut sql = rows(kind, asked.include_columns.or(kind.columned) == Some(true), kind.scope).0;
    sql.push_str(" limit $5 offset $6");
    let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(sql))
        .bind(names(asked.included_schemas.as_ref()))
        .bind(names(asked.excluded_schemas.as_ref()))
        .bind(asked.include_system_schemas || asked.include_default_roles)
        .bind(asked.include_array_types)
        .bind(asked.limit)
        .bind(asked.offset)
        .fetch_all(&mut *asker.read().await?)
        .await?;
    Ok(written(format!("[{}]", rows.join(","))))
}

/// The one with this key, or why there is none.
async fn find(db: &mut PgConnection, kind: &Kind, key: &str) -> Result<String, Refusal> {
    let by_name = kind.key == "name";
    let numbers = key.split('.').filter(|part| part.parse::<u32>().is_ok()).count();
    let numbered = numbers == if kind.path == "columns" { 2 } else { 1 };
    if kind.key.is_empty() || !by_name && (!numbered || key.split('.').count() != numbers) {
        return Err(no_route());
    }
    let condition = format!("r.{}::text = $1", kind.key);
    let found =
        sqlx::query_scalar(rows(kind, true, &condition)).bind(key).fetch_optional(db).await?;
    found.ok_or_else(|| {
        let article = if kind.noun.starts_with('e') { "an" } else { "a" };
        let by = if by_name { "named" } else { "with ID" };
        Refusal::missing(format!("Cannot find {article} {} {by} {key}", kind.noun))
    })
}

async fn one(asker: Asker, Path((path, key)): Path<(String, String)>) -> Answer {
    let kind = kind(&path)?;
    Ok(written(find(&mut *asker.read().await?, kind, &key).await?))
}

/// Has the statements a change comes to written, and runs them; then looks at what there is.
async fn change(
    db: &mut PgConnection,
    kind: &Kind,
    change: &Change,
    body: &Value,
    old: &Value,
) -> Answer {
    check(kind, body)?;
    run(db, change.script, body, old).await?;
    let found: Vec<String> = sqlx::query_scalar(rows(kind, true, change.result))
        .bind(Json(body))
        .bind(Json(old))
        .fetch_all(db)
        .await?;
    match (change.many, &found[..]) {
        (true, _) => Ok(written(format!("[{}]", found.join(",")))),
        (false, [one]) => Ok(written(one.clone())),
        // Not among what is described, or never made.
        (false, _) => Err(Refusal::missing(format!("Cannot find the {}", kind.noun))),
    }
}

async fn run(
    db: &mut PgConnection,
    script: &str,
    body: &Value,
    old: &Value,
) -> Result<(), Refusal> {
    let script = sqlx::query_scalar(AssertSqlSafe(script.to_owned()));
    let script: Option<Option<String>> =
        script.bind(Json(body)).bind(Json(old)).fetch_optional(&mut *db).await?;
    let script = script.ok_or_else(|| {
        Refusal::missing(format!("Cannot find a table with ID {}", body["table_id"]))
    })?;
    if let Some(script) = script {
        sqlx::raw_sql(AssertSqlSafe(script)).execute(db).await?;
    }
    Ok(())
}

/// Words that become part of a statement are among those there are, and nothing is left out for being null or empty.
fn check(kind: &Kind, body: &Value) -> Result<(), Refusal> {
    let bodies = body.as_array().map_or(std::slice::from_ref(body), Vec::as_slice);
    for (body, (field, words)) in
        bodies.iter().flat_map(|body| kind.words.iter().map(move |each| (body, each)))
    {
        let given = &body[*field];
        if !given.is_null() && !words.iter().any(|word| given == word) {
            return Err(Refusal::new(format!("body/{field} must be one of {}", words.join(", "))));
        }
    }
    for (field, given) in bodies.iter().filter_map(Value::as_object).flatten() {
        let objects = OBJECTS.contains(&field.as_str());
        let listed = LISTS.iter().find(|(list, _)| list == field);
        let problem = match (given, listed) {
            (Value::Null, _) if !kind.nulls.contains(&field.as_str()) => "must not be null",
            (Value::Object(_), _) if !objects => "must not be an object",
            (Value::Array(_), None) => "must not be a list",
            (Value::Array(items), Some((_, may_be_empty)))
                if items.is_empty() && !may_be_empty
                    || items.iter().any(|item| item.is_null() || item.is_object() && !objects) =>
            {
                "must be a list of something"
            }
            _ => continue,
        };
        return Err(Refusal::new(format!("body/{field} {problem}")));
    }
    Ok(())
}

type Body = Result<axum::Json<Value>, JsonRejection>;

async fn create(asker: Asker, Path(path): Path<String>, body: Body) -> Answer {
    let create = kind(&path)?.create.as_ref().ok_or_else(no_route)?;
    let axum::Json(body) = body?;
    let mut tx = asker.write().await?;
    let answer = change(&mut tx, kind(&path)?, create, &body, &Value::Null).await?;
    tx.commit().await?;
    Ok(answer)
}

/// Privileges have no key; the body says which to take back.
async fn revoke(asker: Asker, Path(path): Path<String>, body: Body) -> Answer {
    let kind = kind(&path)?;
    let revoke = kind.update.as_ref().filter(|update| update.many).ok_or_else(no_route)?;
    let axum::Json(body) = body?;
    let mut tx = asker.write().await?;
    let answer = change(&mut tx, kind, revoke, &body, &Value::Null).await?;
    tx.commit().await?;
    Ok(answer)
}

async fn update(asker: Asker, Path((path, key)): Path<(String, String)>, body: Body) -> Answer {
    let kind = kind(&path)?;
    let update = kind.update.as_ref().filter(|update| !update.many).ok_or_else(no_route)?;
    let axum::Json(body) = body?;
    let mut tx = asker.write().await?;
    let old = find(&mut tx, kind, &key).await?;
    let old = serde_json::from_str(&old).unwrap_or_default();
    let answer = change(&mut tx, kind, update, &body, &old).await?;
    tx.commit().await?;
    Ok(answer)
}

async fn remove(
    asker: Asker,
    Path((path, key)): Path<(String, String)>,
    query: Result<Query<Asked>, QueryRejection>,
) -> Answer {
    let kind = kind(&path)?;
    let (remove, Query(asked)) = (kind.remove.ok_or_else(no_route)?, query?);
    let mut tx = asker.write().await?;
    let old = find(&mut tx, kind, &key).await?;
    let body = json!({ "cascade": asked.cascade });
    run(&mut tx, remove, &body, &serde_json::from_str(&old).unwrap_or_default()).await?;
    tx.commit().await?;
    Ok(written(old))
}

async fn version(asker: Asker) -> Answer {
    let sql = format!("select row_to_json(r)::text from ({VERSION}) r");
    let version =
        sqlx::query_scalar(AssertSqlSafe(sql)).fetch_one(&mut *asker.read().await?).await?;
    Ok(written(version))
}

async fn generate(
    asker: Asker,
    Path(language): Path<String>,
    query: Result<Query<Asked>, QueryRejection>,
) -> Answer {
    let Query(asked) = query?;
    let mut language = Language::named(&language)
        .ok_or_else(|| Refusal::unsupported(&format!("/pg/generators/{language}")))?;
    if let Some(control) = asked.access_control.filter(|control| !control.is_empty()) {
        language = language.with_access(&control).map_err(|problem| {
            Refusal::new(format!("Query parameter \"access_control\" is invalid: {problem}"))
        })?;
    }
    let options = types::Options {
        schemas: names(asked.included_schemas.as_ref()),
        without: names(asked.excluded_schemas.as_ref()),
        one_to_one: asked.detect_one_to_one_relationships,
        postgrest: asked.postgrest_version.filter(|version| !version.is_empty()),
    };
    Ok(types::write(&mut *asker.read().await?, language, &options).await?.into_response())
}
