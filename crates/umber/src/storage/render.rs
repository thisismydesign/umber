use std::collections::HashMap;
use std::io::ErrorKind;

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};

use super::error::StorageError;
use super::images::Transform;
use super::objects::{LinkQuery, Located, Object, ReadQuery};
use super::{Shared, Storage};
use crate::db::Caller;

type Asked = Query<HashMap<String, String>>;

fn read(asked: &HashMap<String, String>) -> Result<Transform, StorageError> {
    Transform::read("querystring", |name| asked.get(name).cloned().into())
}

pub async fn public(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(asked): Asked,
    Query(query): Query<ReadQuery>,
    request: Request,
) -> Result<Response, StorageError> {
    let transform = read(&asked)?;
    let (place, version) = ((&*bucket, &*name), query.version.as_deref());
    let object = storage.find_public("storage.render.image_public", place, version).await?;
    storage.render(&bucket, &object, &transform, query, None, request).await
}

pub async fn authenticated(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(asked): Asked,
    Query(query): Query<ReadQuery>,
    caller: Caller,
    request: Request,
) -> Result<Response, StorageError> {
    let transform = read(&asked)?;
    let operation = "storage.render.image_authenticated";
    let version = query.version.as_deref();
    let object = storage.find(&caller, operation, (&bucket, &name), version).await?;
    storage.render(&bucket, &object, &transform, query, None, request).await
}

/// Only what was signed is done; the holder cannot ask for more.
pub async fn signed(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(link): Query<LinkQuery>,
    Query(query): Query<ReadQuery>,
    request: Request,
) -> Result<Response, StorageError> {
    let grant = storage.grant(link, "download", &bucket, &name)?;
    let transform = Transform::from_claims(&grant.claims)?;
    let operation = "storage.render.image_sign";
    let object =
        storage.find(&Caller::service(), operation, (&bucket, &name), grant.version()).await?;
    storage.render(&bucket, &object, &transform, query, Some(grant.expires), request).await
}

impl Storage {
    async fn render(
        &self,
        bucket: &str,
        object: &Object,
        transform: &Transform,
        query: ReadQuery,
        expires: Option<i64>,
        request: Request,
    ) -> Result<Response, StorageError> {
        if object.encoding().is_some() {
            return Err(StorageError::image("Cannot transform a content-encoded object"));
        }
        // A drawing has any size already.
        if object.mime().starts_with("image/svg") && transform.keeps_format() {
            return self.serve(bucket, object, query, expires, request).await;
        }
        let path = self.files.path(bucket, &object.name, object.version())?;
        let file = tokio::fs::File::open(&path).await.map_err(|error| match error.kind() {
            ErrorKind::NotFound => {
                tracing::error!(path = %path.display(), "contents are missing");
                StorageError::no_object()
            }
            _ => error.into(),
        })?;
        let file = file.into_std().await;
        let accept = request.headers().get(header::ACCEPT).and_then(|value| value.to_str().ok());
        let takes_webp = accept.is_some_and(|accept| accept.contains("image/webp"));
        let (mime, contents) = self.images.render(file, *transform, takes_webp).await?;
        let (length, body) = contents.stream()?;
        let mut response = ([(header::CONTENT_LENGTH, length)], body).into_response();
        object.describe(&mut response, mime, query, expires);
        response.headers_mut().append(header::VARY, HeaderValue::from_static("accept"));
        let done = transform.described();
        if !done.is_empty() {
            let done = HeaderValue::from_str(&done).expect("plain letters and digits");
            response.headers_mut().insert("x-transformations", done);
        }
        Ok(response)
    }
}
