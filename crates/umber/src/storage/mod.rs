//! `/storage/v1`: buckets and objects, with rows in `storage.*` and contents on local disk.
//!
//! Row security on those tables decides what a caller may do; nothing here second-guesses it.

mod attention;
mod buckets;
mod cdn;
mod error;
mod files;
mod images;
mod listing;
mod objects;
mod render;
mod resumable;
mod robots;
mod s3;
mod uploads;

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use axum::Router;
use axum::body::Body as HttpBody;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use futures_util::StreamExt;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};

pub use cdn::Cdn;
pub use error::StorageError;
pub use resumable::abilities;

use crate::config::{Config, S3Key};
use crate::db::{self, Caller};
use crate::jwt::{Jwt, JwtError};
use files::Files;
use images::Images;
use uploads::Uploads;

pub struct Storage {
    pool: PgPool,
    jwt: Jwt,
    files: Files,
    images: Images,
    uploads: Uploads,
    cdn: Option<Cdn>,
    /// Where clients find this service, after the host.
    path: String,
    /// By that name.
    host: String,
    s3: Option<S3Key>,
    s3_region: String,
    publishable_keys: Vec<String>,
    file_size_limit: u64,
}

type Shared = State<Arc<Storage>>;
/// A JSON body, with malformed ones reported in this service's own shape.
type Body = Result<axum::Json<Value>, axum::extract::rejection::JsonRejection>;

impl Storage {
    pub fn new(config: &Config, pool: PgPool, jwt: Jwt) -> Self {
        let host = config.public_url.split_once("://").map(|(_, rest)| rest);
        let host = host.and_then(|rest| rest.split('/').next());
        let public = url::Url::parse(&config.public_url).map(|url| url.path().to_owned());
        let (lasts, room) = (config.resumable_expiry, config.resumable_limit);
        Self {
            pool,
            jwt,
            files: Files::new(config.storage_dir.clone()),
            images: Images::new(config.storage_dir.join(files::DRAFTS)),
            uploads: Uploads::new(&config.storage_dir, lasts, room),
            cdn: config.cdn.clone(),
            path: format!("{}/storage/v1", public.unwrap_or_default().trim_end_matches('/')),
            host: host.unwrap_or_default().to_owned(),
            s3: config.s3_key.clone(),
            s3_region: config.s3_region.clone(),
            publishable_keys: config.publishable_keys.clone(),
            file_size_limit: config.file_size_limit,
        }
    }

    /// Must run inside a Tokio runtime, which it leaves the clearing up to.
    pub fn router(self) -> Router {
        let storage = Arc::new(self);
        tokio::spawn(clear_up(Arc::downgrade(&storage)));
        Router::new()
            // Uploads are measured as they are written; everything else is JSON, under the usual limit.
            .route("/status", get(|| async { StatusCode::OK }))
            .route("/bucket", get(buckets::list).post(buckets::create))
            .route("/bucket/{id}", get(buckets::get).put(buckets::update).delete(buckets::delete))
            .route("/bucket/{id}/empty", post(buckets::empty))
            .route(
                "/bucket/{id}/lifecycle",
                any(async || StorageError::unsupported("Removing objects by age")),
            )
            .route("/object/list/{bucket}", post(objects::list))
            .route("/object/list-v2/{bucket}", post(listing::list))
            .route("/object/copy", post(objects::copy))
            .route("/object/move", post(objects::relocate))
            .route("/object/sign/{bucket}", post(objects::sign_many))
            .route("/object/sign/{bucket}/{*name}", get(objects::read_signed).post(objects::sign))
            .route(
                "/object/upload/sign/{bucket}/{*name}",
                put(objects::upload_signed)
                    .post(objects::sign_upload)
                    .layer(DefaultBodyLimit::disable()),
            )
            .route("/object/public/{bucket}/{*name}", get(objects::read_public))
            .route("/object/authenticated/{bucket}/{*name}", get(objects::read))
            .route("/object/info/{bucket}/{*name}", get(objects::info))
            .route("/object/info/public/{bucket}/{*name}", get(objects::info_public))
            .route("/object/info/authenticated/{bucket}/{*name}", get(objects::info))
            .route("/object/{bucket}", delete(objects::remove))
            .route(
                "/object/{bucket}/{*name}",
                get(objects::read)
                    .post(objects::upload)
                    .put(objects::replace)
                    .delete(objects::remove_one)
                    .layer(DefaultBodyLimit::disable()),
            )
            .route("/render/image/public/{bucket}/{*name}", get(render::public))
            .route("/render/image/authenticated/{bucket}/{*name}", get(render::authenticated))
            .route("/render/image/sign/{bucket}/{*name}", get(render::signed))
            .route("/cdn", delete(cdn::all))
            .route("/cdn/", delete(cdn::all))
            .route("/cdn/{bucket}", delete(cdn::bucket))
            .route("/cdn/{bucket}/{*name}", delete(cdn::object))
            // S3 has its own word for it.
            .route_layer(from_fn(only_the_current))
            .route("/version", get(async || VERSION))
            .route("/s3", any(s3::root))
            .route("/s3/", any(s3::root))
            .route("/s3/{bucket}", any(s3::bucket))
            .route("/s3/{bucket}/", any(s3::bucket))
            .route("/s3/{bucket}/{*name}", any(s3::object))
            .merge(resumable::router())
            .fallback(fallback)
            .layer(from_fn_with_state(storage.file_size_limit, read_out))
            .with_state(storage)
    }

    /// A transaction as `caller`; policies can read which `operation` it is for.
    async fn begin(
        &self,
        caller: &Caller,
        operation: &str,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        let mut tx = db::begin_as(&self.pool, caller).await?;
        // The second lets rows go on a database that came from Supabase, which refuses deletes in SQL.
        sqlx::query(
            "select pg_catalog.set_config('storage.operation', $1, true), pg_catalog.set_config('storage.allow_delete_query', 'true', true)",
        )
        .bind(operation)
        .execute(&mut *tx)
        .await?;
        Ok(tx)
    }
}

impl FromRequestParts<Arc<Storage>> for Caller {
    type Rejection = StorageError;

    async fn from_request_parts(
        parts: &mut Parts,
        storage: &Arc<Storage>,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
            .unwrap_or_default();
        match storage.jwt.verify(token) {
            Ok(claims) => Ok(Caller::from_claims(claims)),
            Err(JwtError::Expired) => {
                Err(StorageError::denied("\"exp\" claim timestamp check failed"))
            }
            Err(JwtError::Signature) => Err(StorageError::denied("signature verification failed")),
            Err(JwtError::Malformed) => Err(StorageError::denied("Invalid Compact JWS")),
        }
    }
}

/// Uploads nobody came back for, now and then for as long as the service is there.
async fn clear_up(storage: Weak<Storage>) {
    while let Some(storage) = storage.upgrade() {
        storage.uploads.sweep().await;
        drop(storage);
        tokio::time::sleep(CLEAR_UP).await;
    }
}

/// Of the storage-api this answers like.
const VERSION: &str = "1.84.19";

const CLEAR_UP: Duration = Duration::from_secs(60);

fn message(text: &str) -> Response {
    axum::Json(json!({ "message": text })).into_response()
}

fn json_body(body: Body) -> Result<Value, StorageError> {
    body.map(|axum::Json(value)| value).map_err(|e| StorageError::invalid(e.body_text()))
}

/// The bucket and name in a path, checked before anything uses them.
fn located(Path((bucket, name)): Path<(String, String)>) -> Result<(String, String), StorageError> {
    files::check_name(&name)?;
    Ok((bucket, name))
}

fn required<'a>(body: &'a Value, field: &str) -> Result<&'a str, StorageError> {
    body[field]
        .as_str()
        .ok_or_else(|| StorageError::invalid(format!("body must have required property '{field}'")))
}

// A field that is there with another type is refused: passed over, it would leave a bucket public. Text for a switch or
// a number is read as Supabase reads it.

fn text<'a>(body: &'a Value, field: &str) -> Result<Option<&'a str>, StorageError> {
    match &body[field] {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text)),
        _ => Err(StorageError::invalid(format!("body/{field} must be string"))),
    }
}

fn switch(body: &Value, field: &str) -> Result<Option<bool>, StorageError> {
    Ok(Some(match body.get(field) {
        None => return Ok(None),
        Some(Value::Null) => false,
        Some(Value::Bool(on)) => *on,
        Some(Value::String(text)) if text == "true" => true,
        Some(Value::String(text)) if text == "false" => false,
        Some(_) => return Err(StorageError::invalid(format!("body/{field} must be boolean"))),
    }))
}

/// A whole number that is at least so much.
fn number(body: &Value, field: &str, least: i64) -> Result<Option<i64>, StorageError> {
    let number = match &body[field] {
        Value::Null => return Ok(None),
        Value::String(text) => text.parse().ok(),
        number => number.as_i64(),
    };
    match number {
        Some(number) if number >= least => Ok(Some(number)),
        Some(_) => Err(StorageError::invalid(format!("body/{field} must be >= {least}"))),
        None => Err(StorageError::invalid(format!("body/{field} must be integer"))),
    }
}

/// Texts, each for itself.
fn texts<'a>(body: &'a Value, field: &str) -> Result<Vec<&'a str>, StorageError> {
    let all = body[field].as_array();
    let all =
        all.ok_or_else(|| StorageError::invalid(format!("body/{field} must be array")))?.iter();
    all.enumerate()
        .map(|(index, one)| match one {
            Value::String(text) => Ok(text.as_str()),
            one if one.get("versionId").is_some() => Err(versions()),
            _ => Err(StorageError::invalid(format!("body/{field}/{index} must be string"))),
        })
        .collect()
}

fn versions() -> StorageError {
    StorageError::unsupported("Keeping versions of an object")
}

/// Another version than the current one is never there, and what is done to it MUST NOT be done to that.
async fn only_the_current(request: Request, next: Next) -> Response {
    let query = request.uri().query().unwrap_or_default();
    if url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "versionId") {
        return versions().into_response();
    }
    next.run(request).await
}

/// The same of a listing, which is of what is there now.
fn list_only_the_current(body: &Value) -> Result<(), StorageError> {
    for filter in ["noncurrentVersions", "deleteMarkers"] {
        if text(body, filter)?.is_some_and(|filter| filter != "exclude") {
            return Err(versions());
        }
    }
    Ok(())
}

/// Reads what is left of a refused request's body. Closing the connection on a client that is still sending would
/// cost it the answer.
async fn read_out(State(limit): State<u64>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let body = Arc::new(Mutex::new(body.into_data_stream()));
    let shared = body.clone();
    let stream = futures_util::stream::poll_fn(move |context| {
        let mut body = shared.lock().unwrap_or_else(PoisonError::into_inner);
        body.poll_next_unpin(context)
    });
    let response = next.run(Request::from_parts(parts, HttpBody::from_stream(stream))).await;
    if !response.status().is_success() {
        let mut left = limit;
        let rest = futures_util::stream::poll_fn(move |context| {
            let mut body = body.lock().unwrap_or_else(PoisonError::into_inner);
            body.poll_next_unpin(context)
        });
        let rest = rest.take_while(|chunk| {
            left = left.saturating_sub(chunk.as_ref().map_or(left, |chunk| chunk.len() as u64));
            std::future::ready(left > 0)
        });
        let _ = tokio::time::timeout(READ_OUT, rest.count()).await;
    }
    response
}

const READ_OUT: Duration = Duration::from_secs(30);

/// Names what is left out on purpose, so a client's developer does not go looking for a typo.
async fn fallback(request: Request) -> Response {
    let path = request.uri().path();
    let unsupported = [("/iceberg", "Analytics buckets"), ("/vector", "Vector buckets")];
    for (prefix, what) in unsupported {
        if path.starts_with(prefix) {
            return StorageError::unsupported(what).into_response();
        }
    }
    let method: &Method = request.method();
    let body = json!({
        "statusCode": "404", "error": "Not Found", "code": "InvalidRequest",
        "message": format!("Route {method}:{path} not found"),
    });
    (StatusCode::NOT_FOUND, axum::Json(body)).into_response()
}
