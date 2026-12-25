//! `/storage/v1`: buckets and objects, with rows in `storage.*` and contents on local disk.
//!
//! Row security on those tables decides what a caller may do; nothing here second-guesses it.

mod buckets;
mod error;
mod files;
mod images;
mod objects;
mod render;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::Body as HttpBody;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use futures_util::StreamExt;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};

pub use error::StorageError;

use crate::config::Config;
use crate::db::{self, Caller};
use crate::jwt::{Jwt, JwtError};
use files::Files;
use images::Images;

#[derive(Clone)]
pub struct Storage {
    pool: PgPool,
    jwt: Jwt,
    files: Files,
    images: Images,
    file_size_limit: u64,
}

type Shared = State<Arc<Storage>>;
/// A JSON body, with malformed ones reported in this service's own shape.
type Body = Result<axum::Json<Value>, axum::extract::rejection::JsonRejection>;

impl Storage {
    pub fn new(config: &Config, pool: PgPool, jwt: Jwt) -> Self {
        Self {
            pool,
            jwt,
            files: Files::new(config.storage_dir.clone()),
            images: Images::new(config.storage_dir.join(files::DRAFTS)),
            file_size_limit: config.file_size_limit,
        }
    }

    pub fn router(self) -> Router {
        Router::new()
            // Uploads are measured as they are written; everything else is JSON, under the usual limit.
            .route("/status", get(|| async { StatusCode::OK }))
            .route("/bucket", get(buckets::list).post(buckets::create))
            .route("/bucket/{id}", get(buckets::get).put(buckets::update).delete(buckets::delete))
            .route("/bucket/{id}/empty", post(buckets::empty))
            .route("/object/list/{bucket}", post(objects::list))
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
            .route("/object/info/authenticated/{bucket}/{*name}", get(objects::info))
            .route("/object/{bucket}", axum::routing::delete(objects::remove))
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
            .fallback(fallback)
            .layer(from_fn_with_state(self.file_size_limit, read_out))
            .with_state(Arc::new(self))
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
            "select set_config('storage.operation', $1, true), set_config('storage.allow_delete_query', 'true', true)",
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
    let unsupported = [
        ("/upload/resumable", "Resumable upload"),
        ("/object/list-v2", "Listing with a cursor"),
        ("/s3", "The S3 protocol"),
        ("/iceberg", "Analytics buckets"),
        ("/vector", "Vector buckets"),
    ];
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
