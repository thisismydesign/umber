//! `/rest/v1`: the exposed schemas as PostgREST serves them.
//!
//! Postrust's engine parses, plans and runs the requests; docs/technical.md says why. What it leaves to its host is
//! here: the schema it works from, kept current, and the description of that schema.

mod csv;
mod openapi;
mod schema;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use postrust_auth::{JwtCache, JwtConfig, JwtKeys};
use postrust_core::api_request::parse_query_params;
use postrust_core::api_request::query_params::parse_select;
use postrust_core::db::DbError;
use postrust_core::{AppConfig, SchemaCache};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Notify;

use crate::config::Config;
use crate::db::{self, Caller};
use crate::jwt::{Jwt, names_a_secret};
use crate::seen::Seen;
use schema::{Schema, Schemas};

pub struct Rest {
    pool: PgPool,
    schemas: Schemas,
    jwt: JwtConfig,
    tokens: Jwt,
    /// Verified tokens, so a session's signature is checked once.
    verified: Option<JwtCache>,
    public_url: String,
}

/// One request's view, unchanged by a reload while it runs.
struct Snapshot {
    rest: Arc<Rest>,
    schema: Arc<Schema>,
}

impl postrust_engine::State for Snapshot {
    type Db = PgPool;
    type SchemaCache<'a>
        = &'a SchemaCache
    where
        Self: 'a;

    fn db(&self) -> &PgPool {
        &self.rest.pool
    }

    async fn schema_cache(&self) -> &SchemaCache {
        &self.schema.cache
    }

    fn config(&self) -> &AppConfig {
        &self.schema.config
    }

    fn jwt_config(&self) -> &JwtConfig {
        &self.rest.jwt
    }

    fn jwt_cache(&self) -> Option<&JwtCache> {
        self.rest.verified.as_ref()
    }
}

const PATIENCE: Duration = Duration::from_secs(10);
/// Rows are small; files go to Storage.
const MAX_BODY: usize = 50 * 1024 * 1024;

impl Rest {
    /// Reads the schema in the background, and again whenever it changes. Must run inside a Tokio runtime.
    pub fn new(config: &Config, pool: PgPool, tokens: Jwt, changed: Arc<Notify>) -> Self {
        let mut engine = AppConfig::default();
        engine.db_schemas = config.schemas.clone();
        engine.db_extra_search_path = vec!["public".into(), "extensions".into()];
        engine.db_anon_role = Some("anon".into());
        engine.db_max_rows = config.max_rows.map(i64::from);
        engine.max_body_size = MAX_BODY;
        engine.compat_mode = true;

        let secrets = std::iter::once(&config.jwt_secret).chain(&config.previous_jwt_secrets);
        let keys: Vec<_> = secrets
            .map(|secret| json!({ "kty": "oct", "alg": "HS256", "k": URL_SAFE_NO_PAD.encode(secret) }))
            .chain(config.jwt_keys.0.iter().map(|key| key.verifying.clone()))
            .collect();
        let keys = json!({ "keys": keys }).to_string();
        let mut jwt = JwtConfig::default();
        jwt.keys = JwtKeys::from_config(Some(&keys), false).expect("the key set is well formed");
        jwt.anon_role = engine.db_anon_role.clone();

        Self {
            verified: JwtCache::new(true, u64::from(config.jwt_expiry)),
            schemas: Schemas::watch(pool.clone(), changed, engine),
            pool,
            jwt,
            tokens,
            public_url: config.public_url.clone(),
        }
    }

    pub fn router(self) -> Router {
        Router::new().fallback(any(answer)).with_state(Arc::new(self))
    }

    /// The engine looks for a secret by the `kid` a token has, but a secret may have had any or none: the same token
    /// without it.
    fn anonymous(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        let token = headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?;
        let claims = names_a_secret(token).then(|| self.tokens.verify::<Value>(token).ok())??;
        format!("Bearer {}", self.tokens.sign(&claims)).parse().ok()
    }

    /// OpenAPI 2, as PostgREST describes itself. The gateway lets only a secret key ask.
    async fn describe(&self, schema: &Schema, seen: Seen) -> Result<Response, sqlx::Error> {
        let mut tx = db::begin_as(&self.pool, &Caller::service()).await?;
        if schema.config.db_pre_request.is_some() {
            let schemas = &schema.config.db_schemas;
            seen.prepare(&mut tx, schemas).await?.ask_gate(&mut tx).await?;
        }
        let description = openapi::describe(&mut tx, schema, &self.public_url).await?;
        let kind = "application/openapi+json; charset=utf-8";
        Ok(([(header::CONTENT_TYPE, kind)], description.to_string()).into_response())
    }
}

async fn answer(State(rest): State<Arc<Rest>>, request: Request) -> Response {
    let Some(schema) = rest.schemas.current(PATIENCE).await else {
        let body = json!({
            "code": "PGRST002", "details": null, "hint": null,
            "message": "Could not query the database for the schema cache. Retrying.",
        });
        return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response();
    };
    if let Some(refused) = &schema.refused {
        let hint = "Reset it for the role authenticator, then notify pgrst, 'reload config'";
        let body = json!({ "code": "0A000", "details": null, "hint": hint, "message": refused });
        return (StatusCode::NOT_IMPLEMENTED, axum::Json(body)).into_response();
    }
    if request.uri().path() == "/" && matches!(*request.method(), Method::GET | Method::HEAD) {
        let seen = Seen::new(request.method(), request.uri(), request.headers());
        return rest.describe(&schema, seen).await.unwrap_or_else(|error| {
            let error = DbError::from(error);
            if error.as_database().is_none() {
                tracing::error!(%error, "could not describe the schema");
            }
            postrust_engine::error_response(error.into(), true).map(Body::from)
        });
    }
    let mut request = request;
    if let Some(uri) = legible(request.uri()) {
        *request.uri_mut() = uri;
    }
    if let Some(error) = unreadable_select(request.uri()) {
        return postrust_engine::error_response(error, true).map(Body::from);
    }
    if let Some(token) = rest.anonymous(request.headers()) {
        request.headers_mut().insert(header::AUTHORIZATION, token);
    }
    let accept = request.headers().get(header::ACCEPT).map(HeaderValue::as_bytes);
    let as_csv = accept.is_some_and(|accept| accept.starts_with(b"text/csv"));
    if as_csv {
        let json = HeaderValue::from_static("application/json");
        request.headers_mut().insert(header::ACCEPT, json);
    }
    let snapshot = Snapshot { rest, schema };
    let mut response = postrust_engine::handle(&snapshot, request).await;
    if as_csv && response.status().is_success() && !response.body().is_empty() {
        let Some(rows) = csv::from_json(response.body()) else {
            let body = json!({
                "code": "PGRST107", "details": null, "hint": null,
                "message": "None of these media types are available: text/csv",
            });
            return (StatusCode::NOT_ACCEPTABLE, axum::Json(body)).into_response();
        };
        *response.body_mut() = rows.into();
        let kind = HeaderValue::from_static("text/csv; charset=utf-8");
        response.headers_mut().insert(header::CONTENT_TYPE, kind);
    }
    as_postgrest(response, snapshot.schema.config.default_schema()).map(Body::from)
}

/// The engine, being like PostgREST, answers a `select` it cannot read to the end with the columns before that.
/// PostgREST has stopped doing so.
fn unreadable_select(uri: &Uri) -> Option<postrust_core::Error> {
    let query = uri.query().unwrap_or_default();
    let pairs = url::form_urlencoded::parse(query.as_bytes());
    let mut selects = pairs.filter(|(name, _)| name == "select");
    selects.find_map(|(_, select)| parse_select(&select).err())
}

/// Whether a request's filters narrow the rows it is about, rather than what is embedded in them.
pub fn restricts_rows(uri: &Uri) -> Option<bool> {
    let read = legible(uri);
    let uri = read.as_ref().unwrap_or(uri);
    let query = parse_query_params(uri.query().unwrap_or_default(), false).ok()?;
    let trees = query.logic.iter().any(|(embedded, _)| embedded.is_empty());
    Some(trees || !query.filters_root.is_empty())
}

/// The query as the engine can read it, if it is not already.
///
/// It takes the quotes the JavaScript client puts around each name in `columns`, and anybody may in `order`, for part of
/// the name.
fn legible(uri: &Uri) -> Option<Uri> {
    let query =
        uri.query().filter(|query| query.contains("columns=") || query.contains("order="))?;
    let pairs = query.split('&').map(|pair| {
        if let Some(names) = pair.strip_prefix("columns=") {
            return format!("columns={}", without_quotes(names));
        }
        if let Some((of, terms)) = pair.split_once('=')
            && (of == "order" || of.ends_with(".order"))
        {
            return format!("{of}={}", without_quotes_in_order(terms));
        }
        pair.to_owned()
    });
    format!("{}?{}", uri.path(), pairs.collect::<Vec<_>>().join("&")).parse().ok()
}

fn without_quotes(names: &str) -> String {
    let names = names.replace('+', " ");
    let names = percent_decode_str(&names).decode_utf8_lossy();
    let bare = names.split(',').map(|name| {
        let inner = name.trim().strip_prefix('"').and_then(|name| name.strip_suffix('"'));
        utf8_percent_encode(inner.unwrap_or(name), NON_ALPHANUMERIC).to_string()
    });
    bare.collect::<Vec<_>>().join(",")
}

/// Of names that need none there: one with a comma, a point, a bracket or an arrow in it is left for the engine to
/// refuse.
fn without_quotes_in_order(terms: &str) -> String {
    let terms = terms.replace('+', " ");
    let terms = percent_decode_str(&terms).decode_utf8_lossy();
    let mut bare = String::new();
    let mut rest = &*terms;
    while let Some((before, quoted)) = rest.split_once('"') {
        let Some((name, after)) = quoted.split_once('"') else { break };
        let alone = (before.is_empty() || before.ends_with([',', ' ', '(']))
            && (after.is_empty()
                || after.starts_with([',', '.', ' ', ')'])
                || after.starts_with("->"));
        let plain = !name.is_empty() && !name.contains([',', '.', '(', ')', ':', '\\']);
        let bared = alone && plain && !name.contains("->") && name.trim() == name;
        bare += before;
        bare += &if bared { name.to_owned() } else { format!("\"{name}\"") };
        rest = after;
    }
    bare += rest;
    utf8_percent_encode(&bare, NON_ALPHANUMERIC).to_string()
}

/// The last differences between the engine's answers and PostgREST's.
fn as_postgrest(mut response: Response<Bytes>, schema: &str) -> Response<Bytes> {
    const PROFILE: HeaderName = HeaderName::from_static("content-profile");
    let kind = response.headers().get(header::CONTENT_TYPE).map(HeaderValue::as_bytes);
    if kind == Some(b"application/json") {
        let kind = HeaderValue::from_static("application/json; charset=utf-8");
        response.headers_mut().insert(header::CONTENT_TYPE, kind);
    }
    if response.status().is_success() && !response.headers().contains_key(PROFILE) {
        let name = HeaderValue::from_str(schema).ok();
        name.map(|name| response.headers_mut().insert(PROFILE, name));
    }
    response
}
