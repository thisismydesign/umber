//! `/upload/resumable`: files sent in pieces, by the protocol of tus.io, version 1.0.0.
//!
//! The caller's right to write is asked of PostgreSQL when an upload starts, with each piece, and when the last one
//! makes it an object.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::routing::{head, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::buckets::Rules;
use super::error::StorageError;
use super::files::{check_bucket_name, check_name};
use super::objects::{
    Description, Grant, LinkQuery, MAX_HEADER, Target, content_encoding, header, http_date, shown,
};
use super::uploads::{Found, Info, Pool, Turn, Upload};
use super::{Shared, Storage, robots};
use crate::auth::network;
use crate::db::Caller;
use crate::gateway::ClientAddr;

const VERSION: &str = "1.0.0";
const TUS_RESUMABLE: HeaderName = HeaderName::from_static("tus-resumable");
const LENGTH: HeaderName = HeaderName::from_static("upload-length");
/// Says that the length comes later.
const DEFERRED: HeaderName = HeaderName::from_static("upload-defer-length");
const OFFSET: HeaderName = HeaderName::from_static("upload-offset");
const METADATA: HeaderName = HeaderName::from_static("upload-metadata");
const EXPIRES: HeaderName = HeaderName::from_static("upload-expires");
const CONTENTS: &str = "application/offset+octet-stream";
/// A signed link's path; what allows the upload is its signature, not the caller.
const SIGNED: &str = "/upload/resumable/sign";
const MAX_METADATA: usize = MAX_HEADER;

/// The protocol's refusals are plain text.
#[derive(Debug, PartialEq)]
pub struct Refusal {
    pub status: StatusCode,
    pub message: String,
}

impl Refusal {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    fn invalid(header: &HeaderName) -> Self {
        Self::new(StatusCode::BAD_REQUEST, format!("Invalid {header}\n"))
    }

    fn required(header: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, format!("{header} header required\n"))
    }

    pub fn unknown() -> Self {
        Self::new(StatusCode::NOT_FOUND, "The file for this url was not found\n")
    }

    /// More came than there was to be, or if that was not said, than there may be.
    pub fn past(upload: &Upload) -> Self {
        match upload.length() {
            Some(_) => Self::new(StatusCode::PAYLOAD_TOO_LARGE, "upload's size exceeded\n"),
            None => Self::too_large(),
        }
    }

    /// Clients try again after this one by themselves.
    pub fn busy() -> Self {
        Self::new(StatusCode::LOCKED, "Another request is still writing this upload\n")
    }

    pub fn too_large() -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "Maximum size exceeded\n")
    }

    /// Whoever comes back finds what had arrived.
    pub fn silent() -> Self {
        let message = "TUS request body idle timeout - no bytes received";
        Self::new(StatusCode::REQUEST_TIMEOUT, message)
    }

    pub fn overtaken() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "Request aborted due to lock acquired")
    }

    pub fn broken_off() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "Something went wrong receiving the file\n")
    }

    pub fn full() -> Self {
        let message = "Too much is being uploaded; finish or cancel other uploads first\n";
        Self::new(StatusCode::TOO_MANY_REQUESTS, message)
    }
}

impl From<StorageError> for Refusal {
    fn from(error: StorageError) -> Self {
        let status = StatusCode::from_u16(error.status).unwrap_or(error.http);
        Self::new(status, error.message)
    }
}

impl From<std::io::Error> for Refusal {
    fn from(error: std::io::Error) -> Self {
        StorageError::from(error).into()
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (self.status, self.message).into_response()
    }
}

pub fn router() -> Router<Arc<Storage>> {
    let one = || head(status).patch(append).delete(cancel);
    Router::new()
        .route("/upload/resumable", post(create))
        .route("/upload/resumable/", post(create))
        .route("/upload/resumable/{id}", one())
        .route(SIGNED, post(create))
        .route("/upload/resumable/sign/{id}", one())
        .route_layer(from_fn(speak))
}

/// Both sides name the version of the protocol, every time.
async fn speak(request: Request, next: Next) -> Response {
    let mut response = match header(request.headers(), TUS_RESUMABLE.as_str()) {
        Some(VERSION) => next.run(request).await,
        Some(_) => Refusal::invalid(&TUS_RESUMABLE).into_response(),
        None => {
            let message = "Tus-Resumable Required\n";
            Refusal::new(StatusCode::PRECONDITION_FAILED, message).into_response()
        }
    };
    response.headers_mut().insert(TUS_RESUMABLE, HeaderValue::from_static(VERSION));
    response
}

/// What a client may find out before it starts; the gateway adds it to its answer to `OPTIONS`.
pub fn abilities(file_size_limit: u64, room: u64) -> [(HeaderName, HeaderValue); 4] {
    let named = HeaderName::from_static;
    let limit = file_size_limit.min(Pool::People.of(room));
    [
        (TUS_RESUMABLE, HeaderValue::from_static(VERSION)),
        (named("tus-version"), HeaderValue::from_static(VERSION)),
        (
            named("tus-extension"),
            HeaderValue::from_static(
                "creation,creation-with-upload,creation-defer-length,termination,expiration",
            ),
        ),
        (named("tus-max-size"), limit.into()),
    ]
}

/// Who writes: the caller, or whoever signed a link and has let its holder.
struct Writer {
    caller: Caller,
    owner: Option<String>,
    upsert: bool,
    pool: Pool,
    /// Within the pool.
    who: String,
}

impl Writer {
    async fn of(
        storage: &Arc<Storage>,
        parts: &mut Parts,
        bucket: &str,
        name: &str,
    ) -> Result<Self, StorageError> {
        if parts.uri.path().starts_with(SIGNED) {
            let signature = header(&parts.headers, "x-signature").ok_or_else(|| StorageError {
                message: "Missing x-signature header".into(),
                ..StorageError::invalid_signature()
            })?;
            let link = LinkQuery { token: Some(signature.to_owned()) };
            let Grant { owner, upsert, .. } = storage.grant(link, "upload", bucket, name)?;
            // Whoever signed it may have given it to anybody.
            let who = format!("link {bucket}/{name}");
            return Ok(Self { caller: Caller::service(), owner, upsert, pool: Pool::Others, who });
        }
        let caller = Caller::from_request_parts(parts, storage).await?;
        let owner = caller.user_id().map(str::to_owned);
        let (pool, who) = standing(&caller, parts);
        let upsert = header(&parts.headers, "x-upsert") == Some("true");
        Ok(Self { caller, owner, upsert, pool, who })
    }

    fn target<'a>(&'a self, info: &'a Info, operation: &'static str) -> Target<'a> {
        let owner = self.owner.as_deref();
        let Info { bucket, name, .. } = info;
        let upsert = self.upsert;
        Target { caller: &self.caller, owner, bucket, name, upsert, over: None, operation }
    }
}

/// Whose room a caller's unfinished uploads take, and by what name.
pub fn standing(caller: &Caller, parts: &Parts) -> (Pool, String) {
    // A guest has an account for the asking.
    let known = caller.user_id().filter(|_| caller.claims["is_anonymous"] != true);
    match known {
        _ if caller.role == "service_role" => (Pool::Secret, caller.role.clone()),
        Some(user) => (Pool::People, user.to_owned()),
        None => {
            let address = parts.extensions.get::<ClientAddr>().map(|it| network(it.0));
            (Pool::Others, format!("address {address:?}"))
        }
    }
}

const CREATE: &str = "storage.tus.upload.create";
const PART: &str = "storage.tus.upload.part";
const DELETE: &str = "storage.tus.upload.delete";

/// `key base64,key base64,key`
fn read(metadata: &str) -> Option<HashMap<&str, String>> {
    let mut read = HashMap::new();
    for pair in metadata.split(',') {
        let (key, value) = pair.split_once(' ').unwrap_or((pair, ""));
        let value = String::from_utf8_lossy(&STANDARD.decode(value).ok()?).into_owned();
        let plain = !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_graphic());
        if !plain || read.insert(key, value).is_some() {
            return None;
        }
    }
    Some(read)
}

/// What a client said of its file.
fn description(metadata: &str) -> Description {
    let said = read(metadata).unwrap_or_default();
    let said = |key: &str| said.get(key).cloned().unwrap_or_default();
    let (mime, seconds) = (said("contentType"), said("cacheControl"));
    let numeric = !seconds.is_empty() && seconds.bytes().all(|byte| byte.is_ascii_digit());
    Description {
        mime: if mime.is_empty() { "application/octet-stream".into() } else { mime },
        cache_control: if numeric { format!("max-age={seconds}") } else { "no-cache".into() },
        // Checked when the upload began.
        encoding: content_encoding(&said("contentEncoding")).unwrap_or_default(),
        robots: None,
        user_metadata: serde_json::from_str(&said("metadata")).ok(),
    }
}

fn number(headers: &HeaderMap, name: &HeaderName) -> Result<Option<u64>, Refusal> {
    let Some(value) = headers.get(name) else { return Ok(None) };
    let digits = value.to_str().ok().filter(|text| text.bytes().all(|b| b.is_ascii_digit()));
    match digits.and_then(|text| text.parse().ok()) {
        Some(number) => Ok(Some(number)),
        None => Err(Refusal::invalid(name)),
    }
}

/// Whether a request brings contents, by the type the protocol has for them.
fn brings_contents(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_TYPE).is_some_and(|kind| kind == CONTENTS)
}

async fn create(State(storage): Shared, request: Request) -> Result<Response, Refusal> {
    let (mut parts, body) = request.into_parts();
    let headers = &parts.headers;
    if headers.contains_key("upload-concat") {
        let message = "Putting an upload together from several is not supported by Umber\n";
        return Err(Refusal::new(StatusCode::NOT_IMPLEMENTED, message));
    }
    let robots = robots::read(headers)?;
    let length = number(headers, &LENGTH)?;
    if number(headers, &DEFERRED)?.is_some_and(|deferred| deferred != 1) {
        return Err(Refusal::invalid(&DEFERRED));
    }
    if length.is_some() == headers.contains_key(DEFERRED) {
        let message = "Upload-Length or Upload-Defer-Length header required\n";
        return Err(Refusal::new(StatusCode::BAD_REQUEST, message));
    }
    let metadata = headers
        .get(METADATA)
        .ok_or_else(|| Refusal::new(StatusCode::BAD_REQUEST, "Metadata header is required"))?;
    let metadata = metadata.to_str().ok().filter(|text| text.len() <= MAX_METADATA);
    let metadata = metadata.ok_or_else(|| Refusal::invalid(&METADATA))?.to_owned();
    let said = read(&metadata).ok_or_else(|| Refusal::invalid(&METADATA))?;
    let said = |key: &str| said.get(key).cloned().unwrap_or_default();
    content_encoding(&said("contentEncoding"))?;
    let (bucket, name) = (said("bucketName"), said("objectName"));
    check_bucket_name(&bucket)?;
    check_name(&name)?;

    let writer = Writer::of(&storage, &mut parts, &bucket, &name).await?;
    let (pool, who, since) = (writer.pool, writer.who.clone(), Utc::now().timestamp());
    let info = Info {
        bucket,
        name,
        length,
        late_length: None,
        pool,
        who,
        since,
        object: None,
        parts: false,
        robots,
    };
    let rules = storage.may_write(&writer, &info, &metadata, CREATE).await?;
    if length > Some(rules.size_limit(storage.file_size_limit)) {
        return Err(Refusal::too_large());
    }
    rules.check_mime(&description(&metadata).mime)?;
    let upload = storage.uploads.start(info, metadata).await?;

    let place = format!("{}{}/{}", storage.path, parts.uri.path().trim_end_matches('/'), upload.id);
    let mut answer = StatusCode::CREATED.into_response();
    if length == Some(0) || brings_contents(&parts.headers) {
        let turn = upload.turn().await?;
        let taken =
            storage.take(upload.clone(), turn, (writer, CREATE), 0, &parts.headers, body).await;
        if taken.is_err() {
            // The client was not told where it is.
            storage.uploads.remove(&upload).await;
        }
        answer = taken?;
        *answer.status_mut() = StatusCode::CREATED;
    } else {
        storage.tell_expiry(&upload, &mut answer);
    }
    let place = HeaderValue::from_str(&place).expect("a path that was a request's, and digits");
    answer.headers_mut().insert(header::LOCATION, place);
    Ok(answer)
}

/// What a request is about, and who makes it.
async fn known(
    storage: &Arc<Storage>,
    id: &str,
    parts: &mut Parts,
) -> Result<(Found, Writer), Refusal> {
    let id = id.parse().map_err(|_| Refusal::unknown())?;
    let found = storage.uploads.find(id)?;
    let info = match &found {
        Found::UnderWay(upload) => &upload.info,
        Found::Finished(_, info) => info,
    };
    if info.parts {
        return Err(Refusal::unknown());
    }
    let writer = Writer::of(storage, parts, &info.bucket, &info.name).await?;
    Ok((storage.settled(found).await?, writer))
}

async fn status(
    State(storage): Shared,
    Path(id): Path<String>,
    request: Request,
) -> Result<Response, Refusal> {
    let (mut parts, _) = request.into_parts();
    let (mut found, _) = known(&storage, &id, &mut parts).await?;
    let _turn;
    if let Found::UnderWay(upload) = &found {
        _turn = upload.turn().await?;
        // Whoever had it before may have finished the upload, or cancelled it.
        found = storage.uploads.find(upload.id)?;
    }
    let (mut answer, length) = match found {
        Found::Finished(id, info) => (done(id, &info), info.length),
        Found::UnderWay(upload) => {
            let metadata = storage.uploads.metadata(upload.id).await?;
            let metadata = HeaderValue::from_str(&metadata).expect("it was a header");
            let (offset, length) = storage.uploads.received(&upload).await;
            let mut answer = [(OFFSET, offset.into()), (METADATA, metadata)].into_response();
            storage.tell_expiry(&upload, &mut answer);
            (answer, length)
        }
    };
    *answer.status_mut() = StatusCode::OK;
    let headers = answer.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    match length {
        Some(length) => headers.insert(LENGTH, length.into()),
        None => headers.insert(DEFERRED, HeaderValue::from_static("1")),
    };
    Ok(answer)
}

async fn append(
    State(storage): Shared,
    Path(id): Path<String>,
    request: Request,
) -> Result<Response, Refusal> {
    let (mut parts, body) = request.into_parts();
    let offset = number(&parts.headers, &OFFSET)?;
    let offset = offset.ok_or_else(|| Refusal::required("Upload-Offset"))?;
    if !parts.headers.contains_key(header::CONTENT_TYPE) {
        return Err(Refusal::required("Content-Type"));
    }
    if !brings_contents(&parts.headers) {
        return Err(Refusal::invalid(&header::CONTENT_TYPE));
    }
    let (found, writer) = known(&storage, &id, &mut parts).await?;
    let upload = match found {
        Found::Finished(id, info) => return Ok(done(id, &info)),
        Found::UnderWay(upload) => upload,
    };
    let Some(mut turn) = storage.turn(&writer, &upload, PART).await? else {
        // Somebody else sent the last piece meanwhile, or gave it up.
        return Ok(done(upload.id, &*storage.uploads.finished(upload.id)?));
    };
    if storage.uploads.received(&upload).await.0 != offset {
        return Err(Refusal::new(StatusCode::CONFLICT, "Upload-Offset conflict\n"));
    }
    // Whoever did not hear that it was noted says it again.
    if let Some(length) = number(&parts.headers, &LENGTH)?.filter(|it| upload.length() != Some(*it))
    {
        if upload.length().is_some() || length < offset {
            return Err(Refusal::invalid(&LENGTH));
        }
        if length > storage.most(&upload).await? {
            return Err(Refusal::too_large());
        }
        let (storage, upload) = (storage.clone(), upload.clone());
        turn = apart(async move {
            storage.uploads.declare(&upload, length).await?;
            Ok::<_, Refusal>(turn)
        })
        .await?;
    }
    storage.take(upload, turn, (writer, PART), offset, &parts.headers, body).await
}

async fn cancel(
    State(storage): Shared,
    Path(id): Path<String>,
    request: Request,
) -> Result<Response, Refusal> {
    let (mut parts, _) = request.into_parts();
    let (found, writer) = known(&storage, &id, &mut parts).await?;
    let whole = "Cannot terminate an already completed upload";
    let whole = || Refusal::new(StatusCode::BAD_REQUEST, whole);
    let Found::UnderWay(upload) = found else { return Err(whole()) };
    let turn = storage.turn(&writer, &upload, DELETE).await?;
    if turn.is_none() {
        storage.uploads.finished(upload.id)?;
        return Err(whole());
    }
    storage.uploads.remove(&upload).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn done(id: Uuid, info: &Info) -> Response {
    let named = |id: Uuid| HeaderValue::from_str(&id.to_string()).expect("digits");
    let headers = [
        (OFFSET, info.length.unwrap_or_default().into()),
        (HeaderName::from_static("tus-complete"), HeaderValue::from_static("1")),
        (HeaderName::from_static("supabase-object-id"), named(info.object.unwrap_or_default())),
        (HeaderName::from_static("supabase-object-version-id"), named(id)),
    ];
    (StatusCode::NO_CONTENT, headers).into_response()
}

/// Work that a client cannot stop halfway by going away.
pub async fn apart<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> T {
    tokio::spawn(work).await.expect("writing does not panic")
}

impl Storage {
    fn tell_expiry(&self, upload: &Upload, answer: &mut Response) {
        let at = DateTime::from_timestamp(self.uploads.expires(&upload.info), 0);
        let at = HeaderValue::from_str(&http_date(at.unwrap_or_default())).expect("plain text");
        answer.headers_mut().insert(EXPIRES, at);
    }

    /// Fails as writing the object would.
    async fn may_write(
        &self,
        writer: &Writer,
        info: &Info,
        metadata: &str,
        operation: &'static str,
    ) -> Result<Rules, StorageError> {
        let said = description(metadata);
        let shown = shown(&said.mime, info.length, said.encoding.as_deref());
        self.rehearse(&writer.target(info, operation), &shown, said.user_metadata.as_ref()).await
    }

    /// The right to change an upload, for one who may write the object; nothing if the upload has ended by then.
    async fn turn(
        &self,
        writer: &Writer,
        upload: &Upload,
        operation: &'static str,
    ) -> Result<Option<Turn>, Refusal> {
        let metadata = self.uploads.metadata(upload.id).await;
        self.may_write(writer, &upload.info, &metadata?, operation).await?;
        let turn = upload.turn().await?;
        // Whoever had it before may have made it an object and not noted that. Sent again, it would be in that one's place.
        let is_over = upload.is_gone()
            || self.uploads.is_whole(upload).await
                && matches!(self.outcome(upload.id).await?, Found::Finished(..));
        Ok((!is_over).then_some(turn))
    }

    /// An upload that is whole may be an object already, if whoever made it one did not live to note it.
    async fn settled(&self, found: Found) -> Result<Found, Refusal> {
        let Found::UnderWay(upload) = &found else { return Ok(found) };
        if !self.uploads.is_whole(upload).await {
            return Ok(found);
        }
        let _turn = upload.turn().await?;
        self.outcome(upload.id).await
    }

    /// What an upload has come to, asked with its turn: whoever had it before may have made it an object, and not
    /// have lived to note it.
    pub async fn outcome(&self, id: Uuid) -> Result<Found, Refusal> {
        let found = self.uploads.find(id)?;
        let Found::UnderWay(upload) = &found else { return Ok(found) };
        let Info { bucket, name, .. } = &upload.info;
        let object = self.object_of(bucket, name, &id.to_string()).await;
        let Some(object) = object.map_err(StorageError::from)? else { return Ok(found) };
        Ok(Found::Finished(id, self.uploads.finish(upload, object).await))
    }

    /// How long an upload is, or may become.
    async fn most(&self, upload: &Upload) -> Result<u64, StorageError> {
        if let Some(length) = upload.length() {
            return Ok(length);
        }
        let limit = self.rules(&upload.info.bucket).await?.size_limit(self.file_size_limit);
        Ok(limit.min(self.uploads.most(upload)))
    }

    /// Takes a piece, and makes an object of the upload if that was the last.
    async fn take(
        self: &Arc<Self>,
        upload: Arc<Upload>,
        mut turn: Turn,
        (writer, operation): (Writer, &'static str),
        offset: u64,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<Response, Refusal> {
        let brings = header(headers, "content-length").and_then(|length| length.parse().ok());
        let most = self.most(&upload).await?;
        if offset.saturating_add(brings.unwrap_or(0)) > most {
            return Err(Refusal::past(&upload));
        }
        let storage = self.clone();
        apart(async move {
            let reached = storage.uploads.append(&upload, &mut turn, (offset, most), body).await?;
            if upload.length() == Some(reached) {
                let target = writer.target(&upload.info, operation);
                return Ok(done(upload.id, &*storage.complete(&upload, &target).await?));
            }
            let headers = [(OFFSET, HeaderValue::from(reached))];
            let mut answer = (StatusCode::NO_CONTENT, headers).into_response();
            storage.tell_expiry(&upload, &mut answer);
            Ok(answer)
        })
        .await
    }

    async fn complete(&self, upload: &Upload, to: &Target<'_>) -> Result<Arc<Info>, Refusal> {
        match self.make_object(upload, to).await {
            Ok(object) => Ok(self.uploads.finish(upload, object).await),
            Err(error) => {
                // Refused for good, it would only take up space. Another failure may pass.
                if error.status < 500 {
                    self.uploads.remove(upload).await;
                }
                Err(error.into())
            }
        }
    }

    async fn make_object(&self, upload: &Upload, to: &Target<'_>) -> Result<Uuid, StorageError> {
        let metadata = self.uploads.metadata(upload.id).await?;
        let robots = upload.info.robots.clone();
        let said = Description { robots, ..description(&metadata) };
        // The bucket may have changed its mind meanwhile.
        let rules = self.rules(to.bucket).await?;
        rules.check_mime(&said.mime)?;
        let length = upload.length().unwrap_or_default();
        if length > rules.size_limit(self.file_size_limit) {
            return Err(StorageError::too_large());
        }
        // Nothing has read all of it in one go, so this is no digest; it changes when the contents do all the same.
        let version = upload.id.to_string();
        let etag = format!("\"{}\"", upload.id.simple());
        let about = said.stored(&etag, length);
        let draft = self.files.adopt(&self.uploads.path(upload.id)).await?;
        self.publish(to, &draft, &version, &about, said.user_metadata.as_ref()).await
    }
}
