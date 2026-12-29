use std::sync::Arc;

use axum::Json;
use axum::body::Body as HttpBody;
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use futures_util::{Stream, StreamExt, TryStreamExt};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Acquire;
use uuid::Uuid;

use super::buckets::Rules;
use super::error::StorageError;
use super::files::{Draft, Sent, check_bucket_name, check_name};
use super::images::Transform;
use super::listing::Rows;
use super::resumable::apart;
use super::uploads::{Info, Upload};
use super::versions::{self, Contents, Doomed, Gone, Place, Standing, Versioning};
use super::{Body, Shared, Storage, json_body, located, message, required, robots};
use crate::db::{Caller, become_caller};
use crate::jwt::JwtError;

pub type Located = Path<(String, String)>;

#[derive(sqlx::FromRow)]
pub struct Object {
    id: Uuid,
    pub name: String,
    version: Option<String>,
    /// Since when another is current.
    archived_at: Option<DateTime<Utc>>,
    is_versioned: bool,
    pub metadata: Option<Value>,
    pub user_metadata: Option<Value>,
    created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Object {
    fn text(&self, field: &str) -> Option<&str> {
        self.metadata.as_ref()?[field].as_str()
    }

    pub fn mime(&self) -> &str {
        self.text("mimetype").unwrap_or("application/octet-stream")
    }

    fn cache_control(&self) -> &str {
        self.text("cacheControl").unwrap_or("no-cache")
    }

    pub fn encoding(&self) -> Option<&str> {
        self.text("contentEncoding")
    }

    pub fn version(&self) -> &str {
        self.version.as_deref().unwrap_or_default()
    }

    pub fn size(&self) -> Option<u64> {
        self.metadata.as_ref()?["size"].as_u64()
    }

    /// As its contents would be described if they were sent again.
    pub fn description(&self) -> Description {
        Description {
            mime: self.mime().to_owned(),
            cache_control: self.cache_control().to_owned(),
            encoding: self.encoding().map(str::to_owned),
            robots: self.robots().map(str::to_owned),
            user_metadata: self.user_metadata.clone(),
        }
    }

    /// A row may hold what no upload could have said.
    fn robots(&self) -> Option<&str> {
        self.text("xRobotsTag").filter(|said| robots::check(said).is_ok())
    }

    pub fn etag(&self) -> &str {
        self.text("eTag").unwrap_or("\"\"")
    }

    /// The headers every answer with the contents has, whichever form they go out in.
    pub fn describe(
        &self,
        response: &mut Response,
        mime: &str,
        query: ReadQuery,
        expires: Option<i64>,
    ) {
        let mut set = |name: header::HeaderName, value: &str| {
            let value = HeaderValue::from_str(value).ok().filter(|value| !value.is_empty());
            value.map(|value| response.headers_mut().insert(name, value));
        };
        // Whatever becomes of its own.
        set(HeaderName::from_static(ROBOTS), "none");
        // A row may hold anything, and clients refuse an answer whose head is too long.
        let mut left = MAX_HEADER / 2;
        let mut fits = |value: &str| {
            let fits = value.len() <= left;
            left -= if fits { value.len() } else { 0 };
            fits
        };
        let expires = expires.and_then(|at| DateTime::from_timestamp(at, 0));
        let cache_control = if expires.is_none() { self.cache_control() } else { "" };
        for (name, value) in [
            (header::ETAG, self.etag()),
            (header::CONTENT_TYPE, mime),
            (header::CONTENT_ENCODING, self.encoding().unwrap_or_default()),
            (header::CACHE_CONTROL, cache_control),
            (HeaderName::from_static(ROBOTS), self.robots().unwrap_or_default()),
        ] {
            set(name, if fits(value) { value } else { "" });
        }
        set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
        set(header::LAST_MODIFIED, &http_date(self.updated_at));
        set(header::EXPIRES, &expires.map(http_date).unwrap_or_default());
        if runs_scripts(mime) {
            set(header::CONTENT_SECURITY_POLICY, "sandbox");
        }
        if let Some(name) = query.download {
            let own = self.name.rsplit('/').next().unwrap_or_default();
            let name = if name.is_empty() { own } else { &name };
            let value = format!(
                "attachment; filename*=UTF-8''{}",
                utf8_percent_encode(name, NON_ALPHANUMERIC)
            );
            set(header::CONTENT_DISPOSITION, &value);
        }
    }
}

/// What a caller says about the contents it sends.
#[derive(Default, Serialize, Deserialize)]
pub struct Description {
    pub mime: String,
    pub cache_control: String,
    pub encoding: Option<String>,
    /// Which search engines may show it, and how.
    #[serde(default)]
    pub robots: Option<String>,
    pub user_metadata: Option<Value>,
}

impl Description {
    /// What clients are told of an object, by the names S3 has for it.
    pub fn stored(&self, etag: &str, size: u64) -> Value {
        let mut metadata = json!({
            "eTag": etag,
            "size": size,
            "mimetype": self.mime,
            "cacheControl": self.cache_control,
            "lastModified": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            "contentLength": size,
            "httpStatusCode": 200,
        });
        encoded(&mut metadata, self.encoding.as_deref());
        if let Some(robots) = &self.robots {
            metadata["xRobotsTag"] = robots.as_str().into();
        }
        metadata
    }
}

/// An object once it is there.
pub struct Written {
    pub id: Uuid,
    pub etag: String,
}

/// An object to be written, and on whose behalf.
pub struct Target<'a> {
    pub caller: &'a Caller,
    pub owner: Option<&'a str>,
    pub bucket: &'a str,
    pub name: &'a str,
    pub upsert: bool,
    /// The entity tag of what alone it may replace.
    pub over: Option<&'a str>,
    /// For policies that tell requests apart.
    pub operation: &'static str,
}

pub const ROBOTS: &str = "x-robots-tag";

const UPLOAD: &str = "storage.object.upload";
const DELETE: &str = "storage.object.delete_many";

/// What a signed link lets its holder do with the one object it names.
pub struct Grant {
    pub owner: Option<String>,
    pub upsert: bool,
    pub expires: i64,
    /// All that was signed.
    pub claims: Value,
}

impl Grant {
    /// The one it is for, if not whichever is current.
    pub fn version(&self) -> Option<&str> {
        self.claims["versionId"].as_str()
    }
}

const UPLOAD_LINK_SECONDS: i64 = 7200;
const REMOVED_TOGETHER: usize = 16;

#[derive(Deserialize)]
pub struct LinkQuery {
    pub token: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct ReadQuery {
    /// Present but empty asks for a download under the object's own name.
    download: Option<String>,
    #[serde(rename = "versionId")]
    pub version: Option<String>,
}

// Writing

pub async fn upload(
    State(storage): Shared,
    path: Located,
    caller: Caller,
    request: Request,
) -> Result<Response, StorageError> {
    let upsert = header(request.headers(), "x-upsert") == Some("true");
    put(&storage, path, &caller, upsert, request).await
}

/// `PUT` replaces, and creates what is not there.
pub async fn replace(
    State(storage): Shared,
    path: Located,
    caller: Caller,
    request: Request,
) -> Result<Response, StorageError> {
    put(&storage, path, &caller, true, request).await
}

async fn put(
    storage: &Storage,
    path: Located,
    caller: &Caller,
    upsert: bool,
    request: Request,
) -> Result<Response, StorageError> {
    let (bucket, name) = located(path)?;
    let (bucket, name, owner) = (&*bucket, &*name, caller.user_id());
    let target = Target { caller, owner, bucket, name, upsert, over: None, operation: UPLOAD };
    let id = storage.receive(&target, request).await?;
    let body = json!({ "Key": format!("{bucket}/{name}"), "Id": id });
    Ok(Json(body).into_response())
}

/// Lets whoever holds the answer upload one object, as long as the caller could.
pub async fn sign_upload(
    State(storage): Shared,
    path: Located,
    caller: Caller,
    headers: HeaderMap,
) -> Result<Response, StorageError> {
    let (bucket, name) = located(path)?;
    let upsert = header(&headers, "x-upsert") == Some("true");
    let (caller, owner) = (&caller, caller.user_id());
    let (operation, bucket, name) = (UPLOAD, &*bucket, &*name);
    let target = Target { caller, owner, bucket, name, upsert, over: None, operation };
    // Nothing is known of the file yet.
    storage.rehearse(&target, &json!({}), None).await?;
    let now = Utc::now().timestamp();
    let token = storage.jwt.sign(&json!({
        "url": format!("{bucket}/{name}"), "scope": "upload", "owner": caller.user_id(), "upsert": upsert,
        "iat": now, "exp": now + UPLOAD_LINK_SECONDS,
    }));
    let url = format!("/object/upload/sign/{bucket}/{name}?token={token}");
    Ok(Json(json!({ "url": url, "token": token })).into_response())
}

pub async fn upload_signed(
    State(storage): Shared,
    path: Located,
    Query(query): Query<LinkQuery>,
    request: Request,
) -> Result<Response, StorageError> {
    let (bucket, name) = located(path)?;
    let grant = storage.grant(query, "upload", &bucket, &name)?;
    let target = Target {
        caller: &Caller::service(),
        owner: grant.owner.as_deref(),
        bucket: &bucket,
        name: &name,
        upsert: grant.upsert,
        over: None,
        operation: UPLOAD,
    };
    storage.receive(&target, request).await?;
    Ok(Json(json!({ "Key": format!("{bucket}/{name}") })).into_response())
}

pub async fn copy(
    State(storage): Shared,
    caller: Caller,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let (from, version, to) = endpoints(&body)?;
    let upsert = header(&headers, "x-upsert") == Some("true");
    // Onto itself it may be described anew.
    if from == to && !upsert {
        return Err(StorageError::duplicate("KeyAlreadyExists"));
    }
    let source = storage.find(&caller, "storage.object.copy", from, version).await?;
    let target = Target {
        caller: &caller,
        owner: caller.user_id(),
        bucket: to.0,
        name: to.1,
        upsert,
        over: None,
        operation: "storage.object.copy",
    };
    let contents = storage.files.open((from.0, from.1, source.version()), None).await?;
    let mut known = source.metadata.clone().unwrap_or_else(|| json!({}));
    let mut description = source.description();
    if super::switch(&body, "copyMetadata")? == Some(false) {
        for name in ["mimetype", "cacheControl", "contentEncoding"] {
            let Some(given) = super::text(&body["metadata"], name)? else { continue };
            known[name] = given.into();
            match name {
                "mimetype" => description.mime = given.into(),
                "cacheControl" => description.cache_control = given.into(),
                _ => description.encoding = content_encoding(given)?,
            }
        }
        description.user_metadata = match header(&headers, "x-metadata") {
            Some(given) => from_base64(given),
            // What is there keeps what its owner said of it.
            None => {
                let kept = "select user_metadata from storage.objects
                     where bucket_id = $1 and name collate \"C\" = $2 and archived_at is null";
                sqlx::query_scalar(kept)
                    .bind(to.0)
                    .bind(to.1)
                    .fetch_optional(
                        &mut *storage.begin(&Caller::service(), target.operation).await?,
                    )
                    .await?
                    .flatten()
            }
        };
    }
    let id = storage.write(&target, description, known, contents).await?.id;
    // Of what they have just made, whether they may read it or not. Somebody may have removed it since.
    let sql = format!("select {} from storage.objects it where id = $1", versions::ROW);
    let made: Option<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *storage.begin(&Caller::service(), target.operation).await?)
        .await?;
    let mut answer = made.unwrap_or_else(|| json!({}));
    answer["Key"] = format!("{}/{}", to.0, to.1).into();
    answer["Id"] = json!(id);
    Ok(Json(answer).into_response())
}

pub async fn relocate(
    State(storage): Shared,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let (from, version, to) = endpoints(&body)?;
    let object = storage.find(&caller, "storage.object.move", from, version).await?;
    let rules = Rules::of(to.0, &mut *storage.begin(&Caller::service(), "").await?).await?;
    rules.check_mime(object.mime())?;

    let moved = Ok(message("Successfully moved"));
    // Where it is already.
    if from == to && version.is_none() {
        return moved;
    }
    // Both places hold the contents until the row has moved, so a reader always finds them.
    let contents = storage.files.open((from.0, from.1, object.version()), None).await?;
    let limit = rules.size_limit(storage.file_size_limit);
    let draft = storage.files.draft(contents, limit).await?;
    let new = Uuid::new_v4().to_string();
    let mut sent = storage.files.send(&draft, to.0, to.1, &new).await?;
    let mut tx = storage.begin(&Caller::service(), "storage.object.move").await?;
    versions::lock(&mut tx, &[from, to]).await?;
    let kept = versions::versioning(&mut tx, from.0).await?;
    let standing = Standing::of(&mut tx, to).await?;
    let plain = kept == Versioning::Disabled && standing.versioning == Versioning::Disabled;
    // Of a bucket that keeps versions, an old one comes to be the current one again.
    if from == to && plain {
        return moved;
    }
    if plain {
        become_caller(&mut tx, &caller).await?;
        let there = sqlx::query(
            "update storage.objects set bucket_id = $1, name = $2, version = $6, updated_at = now()
             where bucket_id = $3 and name collate \"C\" = $4 and version is not distinct from $5",
        )
        .bind(to.0)
        .bind(to.1)
        .bind(from.0)
        .bind(from.1)
        .bind(&object.version)
        .bind(&new)
        .execute(&mut *tx)
        .await?;
        if there.rows_affected() == 0 {
            return Err(StorageError::no_object());
        }
        storage.files.keep(&mut sent).await?;
        tx.commit().await?;
        storage.discard(from, Some(object.version().to_owned())).await;
        return moved;
    }
    let metadata = object.metadata.clone().unwrap_or_default();
    let user_metadata = object.user_metadata.as_ref();
    let contents = Contents { version: &new, metadata: &metadata, user_metadata };
    let target = Target {
        caller: &caller,
        owner: caller.user_id(),
        bucket: to.0,
        name: to.1,
        upsert: from == to,
        over: None,
        operation: "storage.object.move",
    };
    let mut attempt = tx.begin().await?;
    become_caller(&mut attempt, &caller).await?;
    let gone = sqlx::query(
        "delete from storage.objects
         where bucket_id = $1 and name collate \"C\" = $2 and version is not distinct from $3
           and (archived_at is null or $4)",
    );
    let gone = gone.bind(from.0).bind(from.1).bind(&object.version).bind(version.is_some());
    let gone = gone.execute(&mut *attempt).await?;
    if gone.rows_affected() == 0 {
        return Err(StorageError::no_object());
    }
    standing.try_to_write(&mut attempt, &target, contents).await?;
    attempt.rollback().await?;
    let (_, replaced) = standing.put(&mut tx, to.0, to.1, target.owner, contents).await?;
    let one = [(from.1, object.version())];
    let doomed: (&[&str], &[_]) = if version.is_some() { (&[], &one) } else { (&[from.1], &[]) };
    let gone = versions::take(&mut tx, kept, from.0, target.owner, doomed).await?;
    storage.files.keep(&mut sent).await?;
    tx.commit().await?;
    tokio::join!(storage.discard(to, replaced), storage.clear(from.0, gone));
    moved
}

/// Where a copy or move goes from and to.
fn endpoints(body: &Value) -> Result<(Place<'_>, Option<&str>, Place<'_>), StorageError> {
    let bucket = required(body, "bucketId")?;
    let from = required(body, "sourceKey")?;
    let to = required(body, "destinationKey")?;
    let to_bucket = super::text(body, "destinationBucket")?.unwrap_or(bucket);
    for name in [bucket, to_bucket] {
        check_bucket_name(name)?;
    }
    for name in [from, to] {
        check_name(name)?;
    }
    Ok(((bucket, from), super::text(body, "sourceVersionId")?, (to_bucket, to)))
}

pub async fn remove(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let removed = storage.delete(&caller, DELETE, &bucket, &doomed(&body)?).await?;
    Ok(Json(removed).into_response())
}

pub async fn remove_one(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(query): Query<ReadQuery>,
    caller: Caller,
) -> Result<Response, StorageError> {
    let doomed = match &query.version {
        Some(version) => Doomed { versions: vec![(&name, version)], ..Doomed::default() },
        None => Doomed { names: vec![&name], ..Doomed::default() },
    };
    if storage.delete(&caller, DELETE, &bucket, &doomed).await?.is_empty() {
        return Err(StorageError::no_object());
    }
    Ok(message("Successfully deleted"))
}

/// Names, and versions of names.
fn doomed(body: &Value) -> Result<Doomed<'_>, StorageError> {
    let mut doomed = Doomed::default();
    let all = body["prefixes"].as_array();
    let all = all.ok_or_else(|| StorageError::invalid("body/prefixes must be array"))?;
    // Each of them takes a lock, of which the database has a few thousand for everybody.
    if all.len() > super::versions::AT_ONCE {
        let most = super::versions::AT_ONCE;
        let message = format!("Bulk object requests are limited to {most} objects per request.");
        return Err(StorageError::invalid(message));
    }
    for (index, one) in all.iter().enumerate() {
        match (one, &one["path"], &one["versionId"]) {
            (Value::String(name), ..) => doomed.names.push(name),
            (_, Value::String(name), Value::String(version)) => {
                doomed.versions.push((name, version));
            }
            _ => {
                let message = format!("body/prefixes/{index} must match a schema in anyOf");
                return Err(StorageError::invalid(message));
            }
        }
    }
    Ok(doomed)
}

// Reading

pub async fn read(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(query): Query<ReadQuery>,
    caller: Caller,
    request: Request,
) -> Result<Response, StorageError> {
    let operation = "storage.object.get_authenticated";
    let version = query.version.as_deref();
    let object = storage.find(&caller, operation, (&bucket, &name), version).await?;
    storage.serve(&bucket, &object, query, None, request).await
}

pub async fn read_public(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(query): Query<ReadQuery>,
    request: Request,
) -> Result<Response, StorageError> {
    let (place, version) = ((&*bucket, &*name), query.version.as_deref());
    let object = storage.find_public("storage.object.get_public", place, version).await?;
    storage.serve(&bucket, &object, query, None, request).await
}

pub async fn read_signed(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(link): Query<LinkQuery>,
    Query(query): Query<ReadQuery>,
    request: Request,
) -> Result<Response, StorageError> {
    let grant = storage.grant(link, "download", &bucket, &name)?;
    // Signed for an image as it is transformed, which may show less than the object does.
    if grant.claims.get("transformations").is_some() {
        return Err(StorageError::invalid_signature());
    }
    let operation = "storage.object.get_signed";
    let object =
        storage.find(&Caller::service(), operation, (&bucket, &name), grant.version()).await?;
    storage.serve(&bucket, &object, query, Some(grant.expires), request).await
}

pub async fn info(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(query): Query<ReadQuery>,
    caller: Caller,
) -> Result<Response, StorageError> {
    let (place, version) = ((&*bucket, &*name), query.version.as_deref());
    let object = storage.find(&caller, "storage.object.info", place, version).await?;
    Ok(described(&bucket, &object))
}

pub async fn info_public(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(query): Query<ReadQuery>,
) -> Result<Response, StorageError> {
    let (place, version) = ((&*bucket, &*name), query.version.as_deref());
    let object = storage.find_public("storage.object.info_public", place, version).await?;
    Ok(described(&bucket, &object))
}

fn described(bucket: &str, object: &Object) -> Response {
    let size = object.metadata.as_ref().map(|metadata| &metadata["size"]);
    let body = json!({
        "id": object.id,
        "name": object.name,
        "version": object.version,
        "bucket_id": bucket,
        "size": size,
        "content_type": object.mime(),
        "cache_control": object.cache_control(),
        "content_encoding": object.encoding(),
        "etag": object.text("eTag"),
        "metadata": object.user_metadata.as_ref().unwrap_or(&json!({})),
        "last_modified": object.updated_at,
        "created_at": object.created_at,
        "archived_at": object.archived_at,
        "is_delete_marker": false,
        "is_versioned": object.is_versioned,
    });
    Json(body).into_response()
}

pub async fn sign(
    State(storage): Shared,
    Path((bucket, name)): Located,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let seconds = expires_in(&body)?;
    let version = super::text(&body, "versionId")?;
    let transform = match body.get("transform") {
        None => Transform::default(),
        Some(Value::Object(asked)) => {
            Transform::read("body/transform", |name| asked.get(name).cloned().into())?
        }
        Some(_) => return Err(StorageError::invalid("body/transform must be object")),
    };
    storage.find(&caller, "storage.object.sign", (&bucket, &name), version).await?;
    let url = storage.signed_url((&bucket, &name), version, seconds, transform);
    Ok(Json(json!({ "signedURL": url })).into_response())
}

pub async fn sign_many(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let seconds = expires_in(&body)?;
    if body.get("transform").is_some_and(|value| !value.is_null()) {
        return Err(StorageError::unsupported("Transforming several images at once"));
    }
    let paths = super::texts(&body, "paths")?;
    let mut tx = storage.begin(&caller, "storage.object.sign_many").await?;
    let readable: Vec<String> = sqlx::query_scalar(
        "select name from storage.objects
         where bucket_id = $1 and name collate \"C\" = any($2) and archived_at is null and not is_delete_marker",
    )
    .bind(&bucket)
    .bind(&paths)
    .fetch_all(&mut *tx)
    .await?;
    let answers = paths.iter().map(|path| {
        if readable.iter().any(|name| name == path) {
            let url = storage.signed_url((&bucket, path), None, seconds, Transform::default());
            json!({ "error": null, "path": path, "signedURL": url })
        } else {
            let error = "Either the object does not exist or you do not have access to it";
            json!({ "error": error, "path": path, "signedURL": null })
        }
    });
    Ok(Json(answers.collect::<Vec<_>>()).into_response())
}

fn expires_in(body: &Value) -> Result<i64, StorageError> {
    let seconds = body["expiresIn"]
        .as_i64()
        .ok_or_else(|| StorageError::invalid("body must have required property 'expiresIn'"))?;
    // Within what a date can hold, so adding it to now cannot overflow.
    if (1..=100 * 365 * 24 * 3600).contains(&seconds) {
        Ok(seconds)
    } else {
        Err(StorageError::invalid("body/expiresIn must be >= 1"))
    }
}

/// Folders are made up from names; they come without an id, as clients expect.
pub async fn list(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let rows = Rows::asked(&body, None)?.sql();
    let prefix = required(&body, "prefix")?;
    let exact = super::switch(&body, "exactMatch")? == Some(true);
    let mut folder = prefix.trim_matches('/').to_owned();
    if !folder.is_empty() {
        folder.push('/');
    }
    let sort = &body["sortBy"];
    let descending = match super::text(sort, "order")? {
        None | Some("" | "asc") => false,
        Some("desc") => true,
        Some(_) => {
            let message = "body/sortBy/order must be equal to one of the allowed values";
            return Err(StorageError::invalid(message));
        }
    };
    let order = match (super::text(sort, "column")?.unwrap_or("name"), descending) {
        ("name", false) => "lower(name) collate \"C\", name collate \"C\"",
        ("name", true) => "lower(name) collate \"C\" desc, name collate \"C\" desc",
        ("updated_at", false) => "id is not null, updated_at, name",
        ("updated_at", true) => "id is not null, updated_at desc, name",
        ("created_at", false) => "id is not null, created_at, name",
        ("created_at", true) => "id is not null, created_at desc, name",
        ("last_accessed_at", false) => "id is not null, last_accessed_at, name",
        ("last_accessed_at", true) => "id is not null, last_accessed_at desc, name",
        (column, _) => {
            return Err(StorageError::invalid(format!("Cannot sort by {column}")));
        }
    };
    let folded = format!(
        "with found as (
           select substr(name, length($2) + 1) as rest, id, version, updated_at, created_at, last_accessed_at, metadata,
             archived_at, is_delete_marker, is_versioned
           from storage.objects
           where bucket_id = $1 and starts_with(lower(name) collate \"C\", lower($2 || $3)){rows}
         ), entries as (
           select distinct split_part(rest, '/', 1) as name, null::uuid as id, null as version,
             null::timestamptz as updated_at, null::timestamptz as created_at,
             null::timestamptz as last_accessed_at, null::jsonb as metadata,
             null::timestamptz as archived_at, null::boolean as is_delete_marker, null::boolean as is_versioned
           from found where strpos(rest, '/') > 0
           union all
           select rest, id, version, updated_at, created_at, last_accessed_at, metadata, archived_at,
             is_delete_marker, is_versioned
           from found where strpos(rest, '/') = 0
         )
         select to_json(entries) from entries order by {order}, archived_at desc, version desc limit $4 offset $5"
    );
    let one = format!(
        "select to_json(entry) from (
           select name, id, version, updated_at, created_at, last_accessed_at, metadata, archived_at,
             is_delete_marker, is_versioned
           from storage.objects
           where bucket_id = $1 and name collate \"C\" = $2 and strpos(lower(name), lower($3)) > 0{rows}
           order by {order}, archived_at desc, version desc
         ) entry limit $4 offset $5"
    );
    let (sql, folder) = if exact { (one, prefix) } else { (folded, &*folder) };
    let limit = super::number(&body, "limit", 0)?.unwrap_or(100).min(1500);
    let offset = super::number(&body, "offset", 0)?.unwrap_or(0);
    let search = super::text(&body, "search")?.unwrap_or_default();
    let mut tx = storage.begin(&caller, "storage.object.list").await?;
    let entries: Vec<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(&bucket)
        .bind(folder)
        .bind(search)
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;
    Ok(Json(entries).into_response())
}

impl Storage {
    /// The object, or a version of it, if `caller` may read it.
    pub async fn find(
        &self,
        caller: &Caller,
        operation: &str,
        (bucket, name): Place<'_>,
        version: Option<&str>,
    ) -> Result<Object, StorageError> {
        let which = match version {
            Some(_) => "version = $3",
            None => "archived_at is null and $3 is null",
        };
        let sql = format!(
            "select id, name, version, archived_at, is_versioned, metadata, user_metadata, created_at, updated_at
             from storage.objects
             where bucket_id = $1 and name collate \"C\" = $2 and {which} and not is_delete_marker"
        );
        let mut tx = self.begin(caller, operation).await?;
        let object = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(bucket)
            .bind(name)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?;
        object.ok_or_else(StorageError::no_object)
    }

    /// The object, if anyone may read it.
    pub async fn find_public(
        &self,
        operation: &str,
        place: Place<'_>,
        version: Option<&str>,
    ) -> Result<Object, StorageError> {
        let service = Caller::service();
        let mut tx = self.begin(&service, operation).await?;
        let rules = Rules::of(place.0, &mut *tx).await?;
        drop(tx);
        if !rules.public {
            return Err(StorageError::no_bucket());
        }
        self.find(&service, operation, place, version).await
    }

    fn signed_url(
        &self,
        (bucket, name): Place<'_>,
        version: Option<&str>,
        seconds: i64,
        transform: Transform,
    ) -> String {
        let now = Utc::now().timestamp();
        let mut claims = json!({
            "url": format!("{bucket}/{name}"), "scope": "download", "iat": now, "exp": now + seconds,
        });
        let (steps, format) = transform.claims();
        let service = if steps.is_some() { "render/image" } else { "object" };
        for (claim, value) in
            [("transformations", steps.as_deref()), ("format", format), ("versionId", version)]
        {
            if let Some(value) = value {
                claims[claim] = value.into();
            }
        }
        let token = self.jwt.sign(&claims);
        // The name as it is: clients encode the whole URL themselves.
        format!("/{service}/sign/{bucket}/{name}?token={token}")
    }

    /// What a token allows, when it is for this object and this use.
    pub fn grant(
        &self,
        query: LinkQuery,
        scope: &str,
        bucket: &str,
        name: &str,
    ) -> Result<Grant, StorageError> {
        let token = query.token.ok_or_else(|| {
            StorageError::invalid("querystring must have required property 'token'")
        })?;
        // Links signed before scopes existed carry none, and were for downloads.
        let claims: Value = self.jwt.verify(&token).map_err(|e| {
            StorageError::invalid_token(match e {
                JwtError::Expired => "\"exp\" claim timestamp check failed",
                JwtError::Signature => "signature verification failed",
                JwtError::Malformed => "Invalid Compact JWS",
            })
        })?;
        let for_this = claims["url"].as_str() == Some(&format!("{bucket}/{name}"))
            && claims["scope"].as_str().unwrap_or("download") == scope;
        if !for_this {
            return Err(StorageError::invalid_signature());
        }
        Ok(Grant {
            owner: claims["owner"].as_str().map(str::to_owned),
            upsert: claims["upsert"].as_bool().unwrap_or(false),
            expires: claims["exp"].as_i64().unwrap_or_default(),
            claims,
        })
    }

    pub async fn serve(
        &self,
        bucket: &str,
        object: &Object,
        query: ReadQuery,
        expires: Option<i64>,
        request: Request,
    ) -> Result<Response, StorageError> {
        super::s3::check_conditions(request.headers(), "", object)?;
        let etag = object.etag();
        let unchanged = header(request.headers(), "if-none-match")
            .is_some_and(|seen| seen.split(',').any(|seen| seen.trim() == etag));
        let mut response = if unchanged {
            StatusCode::NOT_MODIFIED.into_response()
        } else {
            let mut bare = Request::new(HttpBody::empty());
            *bare.method_mut() = request.method().clone();
            // An `If-Modified-Since` is answered by the etag above or not at all: a file's time is not the object's.
            // A part of what the client has the rest of; if that has been replaced, it needs the whole again.
            let condition = request.headers().get(header::IF_RANGE);
            let still_same = condition.is_none_or(|seen| seen.as_bytes() == etag.as_bytes());
            let range = request.headers().get(header::RANGE).filter(|_| still_same);
            if let Some(range) = range {
                bare.headers_mut().insert(header::RANGE, range.clone());
            }
            let place = (bucket, &*object.name, object.version());
            self.files.serve(place, object.size().unwrap_or_default(), bare).await?
        };

        object.describe(&mut response, object.mime(), query, expires);
        Ok(response)
    }

    /// Takes a request's body as the target's new contents.
    async fn receive(&self, target: &Target<'_>, request: Request) -> Result<Uuid, StorageError> {
        let headers = request.headers();
        let robots = robots::read(headers)?;
        let encoding = headers.get(header::CONTENT_ENCODING).map(|it| it.to_str());
        let encoding = content_encoding(encoding.map_or("", |it| it.unwrap_or("?")))?;
        // Of a form it is a little more than the file's, as Supabase has it.
        let length = header(headers, "content-length").and_then(|length| length.parse().ok());
        let mime = header(headers, "content-type").map(str::to_owned);
        if mime.as_deref().is_some_and(|mime| mime.starts_with("multipart/form-data")) {
            return self.receive_form(target, length, robots, request).await;
        }
        let description = Description {
            mime: mime.unwrap_or_else(|| "application/octet-stream".into()),
            cache_control: header(headers, "cache-control").unwrap_or("no-cache").into(),
            encoding,
            robots,
            user_metadata: header(headers, "x-metadata").and_then(from_base64),
        };
        let shown = shown(&description.mime, length, description.encoding.as_deref());
        let contents = request.into_body().into_data_stream();
        let contents = contents.map_err(|e| StorageError::invalid(e.to_string()));
        Ok(self.write(target, description, shown, contents).await?.id)
    }

    /// The form a browser sends: fields that describe the file, then the file.
    async fn receive_form(
        &self,
        target: &Target<'_>,
        length: Option<u64>,
        robots: Option<String>,
        request: Request,
    ) -> Result<Uuid, StorageError> {
        let bad = |e: &dyn std::fmt::Display| StorageError::invalid(e.to_string());
        let mut form = Multipart::from_request(request, &()).await.map_err(|e| bad(&e))?;
        let mut cache_control = "no-cache".to_owned();
        let mut user_metadata = None;
        let mut encoding = None;
        let mut mime = String::new();
        while let Some(field) = form.next_field().await.map_err(|e| bad(&e))? {
            match (field.name(), field.file_name()) {
                (Some("cacheControl"), None) => {
                    let value = short_text(field).await?;
                    if value.len() > MAX_HEADER {
                        return Err(StorageError::invalid_parameter("cacheControl"));
                    }
                    cache_control = format!("max-age={value}");
                }
                (Some("metadata"), None) => {
                    let value = short_text(field).await?;
                    user_metadata = serde_json::from_str(&value).ok();
                }
                (Some("userMetadata"), None) => {
                    let value = short_text(field).await?;
                    user_metadata = user_metadata.or_else(|| serde_json::from_str(&value).ok());
                }
                (Some("contentType"), None) => mime = short_text(field).await?,
                (Some("contentEncoding"), None) => {
                    encoding = content_encoding(&short_text(field).await?)?;
                }
                (_, None) => {}
                (_, Some(_)) => {
                    if mime.is_empty() {
                        mime = field.content_type().unwrap_or("application/octet-stream").into();
                    }
                    let description =
                        Description { mime, cache_control, encoding, robots, user_metadata };
                    let encoding = description.encoding.as_deref();
                    let shown = shown(&description.mime, length, encoding);
                    let contents = field.map_err(|e| StorageError::invalid(e.to_string()));
                    return Ok(self.write(target, description, shown, contents).await?.id);
                }
            }
        }
        Err(StorageError::invalid("The form has no file"))
    }

    pub async fn rules(&self, bucket: &str) -> Result<Rules, StorageError> {
        Rules::of(bucket, &mut *self.begin(&Caller::service(), "").await?).await
    }

    /// Fails as the write would, without writing. Policies see what is known of the file by then, see [`shown`].
    pub async fn rehearse(
        &self,
        target: &Target<'_>,
        shown: &Value,
        user_metadata: Option<&Value>,
    ) -> Result<Rules, StorageError> {
        let mut tx = self.begin(&Caller::service(), target.operation).await?;
        let rules = Rules::of(target.bucket, &mut *tx).await?;
        let standing = Standing::of(&mut tx, (target.bucket, target.name)).await?;
        let contents = Contents { version: "", metadata: shown, user_metadata };
        standing.try_to_write(&mut tx, target, contents).await?;
        tx.rollback().await?;
        Ok(rules)
    }

    /// `shown` is what policies are asked about before the contents come.
    pub async fn write(
        &self,
        target: &Target<'_>,
        description: Description,
        shown: Value,
        contents: impl Stream<Item = Result<bytes::Bytes, StorageError>>,
    ) -> Result<Written, StorageError> {
        // Before reading the contents: a caller who may not write must not fill the disk trying.
        let own = description.user_metadata.as_ref();
        let rules = self.rehearse(target, &shown, own).await?;
        rules.check_mime(&description.mime)?;
        let limit = rules.size_limit(self.file_size_limit);
        let draft: Draft = self.files.draft(contents.fuse(), limit).await?;
        let metadata = description.stored(&draft.etag, draft.size);
        let version = Uuid::new_v4().to_string();
        let own = description.user_metadata.as_ref();
        let id = self.publish(target, &draft, &version, &metadata, own).await?;
        Ok(Written { id, etag: draft.etag.clone() })
    }

    /// Makes a draft the target's contents, if the caller may.
    pub async fn publish(
        &self,
        target: &Target<'_>,
        draft: &Draft,
        version: &str,
        metadata: &Value,
        user_metadata: Option<&Value>,
    ) -> Result<Uuid, StorageError> {
        let (bucket, name) = (target.bucket, target.name);

        let mut sent = self.files.send(draft, bucket, name, version).await?;
        let published = self.publish_sent(target, &mut sent, version, metadata, user_metadata);
        let published = published.await;
        sent.take_back().await;
        let (id, replaced) = published?;
        self.discard((bucket, name), replaced).await;
        Ok(id)
    }

    /// Says what the target's contents were until now, too.
    async fn publish_sent(
        &self,
        target: &Target<'_>,
        sent: &mut Sent<'_>,
        version: &str,
        metadata: &Value,
        user_metadata: Option<&Value>,
    ) -> Result<(Uuid, Option<String>), StorageError> {
        let (bucket, name) = (target.bucket, target.name);
        let mut tx = self.begin(&Caller::service(), target.operation).await?;
        versions::lock(&mut tx, &[(bucket, name)]).await?;
        let standing = Standing::of(&mut tx, (bucket, name)).await?;
        let contents = Contents { version, metadata, user_metadata };
        let (id, replaced) = standing.write(&mut tx, target, contents).await?;
        self.files.keep(sent).await?;
        if let Err(error) = tx.commit().await {
            // The answer may be what is missing, and not the commit. Without knowing, a file too many does no harm.
            match self.object_of(bucket, name, version).await {
                Ok(Some(_)) => tracing::warn!(%error, "committed all the same"),
                Ok(None) => {
                    self.files.remove(bucket, name, version).await;
                    return Err(error.into());
                }
                Err(_) => return Err(error.into()),
            }
        }
        Ok((id, replaced))
    }

    async fn discard(&self, (bucket, name): Place<'_>, version: Option<String>) {
        if let Some(version) = version {
            self.clear(bucket, Gone { files: vec![(name.into(), version)], ..Gone::default() })
                .await;
        }
    }

    /// The object that has this version, once whoever is writing it has ended.
    pub async fn object_of(
        &self,
        bucket: &str,
        name: &str,
        version: &str,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        let mut tx = self.begin(&Caller::service(), "").await?;
        versions::lock(&mut tx, &[(bucket, name)]).await?;
        sqlx::query_scalar(
            "select id from storage.objects where bucket_id = $1 and name collate \"C\" = $2 and version = $3",
        )
        .bind(bucket)
        .bind(name)
        .bind(version)
        .fetch_optional(&mut *tx)
        .await
    }

    /// Removes files of uploads that ended when these had been sent, but no object had them yet.
    pub async fn take_back(&self, ended: &[Arc<Upload>]) {
        let take_back = async |upload: &Arc<Upload>| {
            let (Info { bucket, name, .. }, version) = (&upload.info, upload.id.to_string());
            let object = self.object_of(bucket, name, &version).await;
            match &object {
                Ok(None) => self.files.remove(bucket, name, &version).await,
                _ => tracing::info!(bucket, name, version, ?object, "an upload's contents stay"),
            }
        };
        let ended = ended.iter().filter(|_| self.files.are_elsewhere());
        futures_util::stream::iter(ended).for_each_concurrent(REMOVED_TOGETHER, take_back).await;
    }

    /// Removes what the caller may remove, and says what that was.
    pub async fn delete(
        &self,
        caller: &Caller,
        operation: &str,
        bucket: &str,
        doomed: &Doomed<'_>,
    ) -> Result<Vec<Value>, StorageError> {
        let mut tx = self.begin(&Caller::service(), operation).await?;
        let mut gone = versions::remove(&mut tx, caller, bucket, doomed).await?;
        tx.commit().await?;
        let rows = std::mem::take(&mut gone.rows);
        self.clear(bucket, gone).await;
        Ok(rows)
    }

    /// Once the rows are gone. Nothing names the files any more, so it goes on also if the caller leaves.
    pub async fn clear(&self, bucket: &str, gone: Gone) {
        let (files, bucket) = (self.files.clone(), bucket.to_owned());
        apart(async move {
            let remove = async |(name, version): (String, String)| {
                files.remove(&bucket, &name, &version).await;
            };
            let gone = futures_util::stream::iter(gone.files);
            gone.for_each_concurrent(REMOVED_TOGETHER, remove).await;
        })
        .await;
    }
}

/// What policies are shown of a file that has not come yet: what Supabase shows them.
pub fn shown(mime: &str, length: Option<u64>, encoding: Option<&str>) -> Value {
    let mut shown = json!({ "mimetype": mime, "contentLength": length });
    encoded(&mut shown, encoding);
    shown
}

/// Adds the encoding to an object's metadata, if it has one.
fn encoded(metadata: &mut Value, encoding: Option<&str>) {
    if let Some(encoding) = encoding {
        metadata["contentEncoding"] = encoding.into();
    }
}

/// Longer, and what is sent back as a header keeps clients from reading the answer.
pub const MAX_HEADER: usize = 8 * 1024;

/// How contents are packed, as `Content-Encoding` has it and without what stands for not at all.
pub fn content_encoding(said: &str) -> Result<Option<String>, StorageError> {
    let token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    let codings = said.split(',').map(|coding| coding.trim_matches([' ', '\t']));
    let none = |it: &str| ["", "identity", "aws-chunked"].contains(&&*it.to_ascii_lowercase());
    let codings: Vec<_> = codings.filter(|coding| !none(coding)).collect();
    if said.len() > MAX_HEADER || codings.iter().any(|coding| !coding.chars().all(token)) {
        return Err(StorageError::invalid_parameter("contentEncoding"));
    }
    Ok((!codings.is_empty()).then(|| codings.join(", ")))
}

/// A form's field that describes the file; the file alone may be long.
pub async fn short_text(
    mut field: axum::extract::multipart::Field<'_>,
) -> Result<String, StorageError> {
    const MAX: usize = 1024 * 1024;
    let mut text = vec![];
    while let Some(chunk) = field.chunk().await.map_err(|e| StorageError::invalid(e.to_string()))? {
        text.extend_from_slice(&chunk);
        if text.len() > MAX {
            return Err(StorageError::invalid("A field of the form is too long"));
        }
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// Whether an entity tag is among those a client names, any of which will do. Some leave out its quotes, or call it weak.
pub fn is_among(etag: &str, seen: &str) -> bool {
    let bare = |tag: &str| tag.trim_start_matches("W/").trim_matches('"').to_owned();
    seen.split(',').map(str::trim).any(|seen| seen == "*" || bare(seen) == bare(etag))
}

pub fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn from_base64(value: &str) -> Option<Value> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD.decode(value).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn http_date(at: DateTime<Utc>) -> String {
    at.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

/// Shown inline, these would run whatever an uploader put in them on the API's own origin.
pub fn runs_scripts(mime: &str) -> bool {
    let mime = mime.to_ascii_lowercase();
    mime.contains("html") || mime.contains("xml")
}
