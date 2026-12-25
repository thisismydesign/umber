use axum::Json;
use axum::body::Body as HttpBody;
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use futures_util::{Stream, StreamExt};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tower::ServiceExt;
use tower_http::services::ServeFile;
use uuid::Uuid;

use super::buckets::Rules;
use super::error::StorageError;
use super::files::{Draft, check_bucket_name, check_name};
use super::images::Transform;
use super::{Body, Shared, Storage, json_body, located, message, required};
use crate::db::Caller;
use crate::jwt::JwtError;

pub type Located = Path<(String, String)>;

#[derive(sqlx::FromRow)]
pub struct Object {
    id: Uuid,
    pub name: String,
    version: Option<String>,
    metadata: Option<Value>,
    user_metadata: Option<Value>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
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

    pub fn version(&self) -> &str {
        self.version.as_deref().unwrap_or_default()
    }

    fn etag(&self) -> &str {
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
            let value = HeaderValue::from_str(value).ok();
            value.map(|value| response.headers_mut().insert(name, value));
        };
        set(header::ETAG, self.etag());
        set(header::CONTENT_TYPE, mime);
        set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
        set("x-robots-tag".parse().expect("a header name"), "none");
        set(header::LAST_MODIFIED, &http_date(self.updated_at));
        match expires.and_then(|at| DateTime::from_timestamp(at, 0)) {
            Some(at) => set(header::EXPIRES, &http_date(at)),
            None => set(header::CACHE_CONTROL, self.cache_control()),
        }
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
struct Description {
    mime: String,
    cache_control: String,
    user_metadata: Option<Value>,
}

/// An object to be written, and on whose behalf.
struct Target<'a> {
    caller: &'a Caller,
    owner: Option<&'a str>,
    bucket: &'a str,
    name: &'a str,
    upsert: bool,
}

/// What a signed link lets its holder do with the one object it names.
pub struct Grant {
    owner: Option<String>,
    upsert: bool,
    pub expires: i64,
    /// All that was signed.
    pub claims: Value,
}

const UPLOAD_LINK_SECONDS: i64 = 7200;

#[derive(Deserialize)]
pub struct LinkQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
pub struct ReadQuery {
    /// Present but empty asks for a download under the object's own name.
    download: Option<String>,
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
    let target = Target { caller, owner: caller.user_id(), bucket: &bucket, name: &name, upsert };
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
    let target =
        Target { caller: &caller, owner: caller.user_id(), bucket: &bucket, name: &name, upsert };
    storage.rehearse(&target).await?;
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
    let (from, to) = endpoints(&body)?;
    let source = storage.find(&caller, "storage.object.copy", from.0, from.1).await?;
    let target = Target {
        caller: &caller,
        owner: caller.user_id(),
        bucket: to.0,
        name: to.1,
        upsert: header(&headers, "x-upsert") == Some("true"),
    };
    let description = Description {
        mime: source.mime().to_owned(),
        cache_control: source.cache_control().to_owned(),
        user_metadata: source.user_metadata.clone(),
    };
    let contents = storage.files.open(from.0, from.1, source.version()).await?;
    let rules = storage.rehearse(&target).await?;
    let id = storage.write(&target, &rules, description, contents).await?;
    let key = format!("{}/{}", to.0, to.1);
    Ok(Json(json!({ "Key": key, "Id": id })).into_response())
}

pub async fn relocate(
    State(storage): Shared,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let (from, to) = endpoints(&body)?;
    let object = storage.find(&caller, "storage.object.move", from.0, from.1).await?;
    let rules = Rules::of(to.0, &mut *storage.begin(&Caller::service(), "").await?).await?;
    rules.check_mime(object.mime())?;

    // Both places hold the contents until the row has moved, so a reader always finds them.
    let contents = storage.files.open(from.0, from.1, object.version()).await?;
    let limit = rules.size_limit(storage.file_size_limit);
    let draft = storage.files.draft(contents, limit).await?;
    let mut tx = storage.begin(&caller, "storage.object.move").await?;
    lock(&mut tx, [from, to]).await?;
    let moved = sqlx::query(
        "update storage.objects set bucket_id = $1, name = $2, updated_at = now()
         where bucket_id = $3 and name = $4 and version is not distinct from $5",
    )
    .bind(to.0)
    .bind(to.1)
    .bind(from.0)
    .bind(from.1)
    .bind(&object.version)
    .execute(&mut *tx)
    .await?;
    if moved.rows_affected() == 0 {
        return Err(StorageError::no_object());
    }
    storage.files.keep(&draft, to.0, to.1, object.version()).await?;
    tx.commit().await?;
    storage.files.remove(from.0, from.1, object.version()).await;
    Ok(message("Successfully moved"))
}

type Place<'a> = (&'a str, &'a str);

/// Where a copy or move goes from and to.
fn endpoints(body: &Value) -> Result<(Place<'_>, Place<'_>), StorageError> {
    let bucket = required(body, "bucketId")?;
    let from = required(body, "sourceKey")?;
    let to = required(body, "destinationKey")?;
    let to_bucket = body["destinationBucket"].as_str().unwrap_or(bucket);
    for name in [bucket, to_bucket] {
        check_bucket_name(name)?;
    }
    for name in [from, to] {
        check_name(name)?;
    }
    if (bucket, from) == (to_bucket, to) {
        return Err(StorageError::duplicate("KeyAlreadyExists"));
    }
    Ok(((bucket, from), (to_bucket, to)))
}

/// One writer at a time per object, so the version a writer replaces is the one it removes.
async fn lock(
    tx: &mut Transaction<'static, Postgres>,
    mut places: [Place<'_>; 2],
) -> Result<(), sqlx::Error> {
    // In one order everywhere, so two writers cannot wait for each other.
    places.sort();
    for (bucket, name) in places {
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1 || '/' || $2, 0))")
            .bind(bucket)
            .bind(name)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

pub async fn remove(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let names: Vec<&str> = body["prefixes"]
        .as_array()
        .ok_or_else(|| StorageError::invalid("body must have required property 'prefixes'"))?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let removed = storage.delete(&caller, &bucket, &names).await?;
    Ok(Json(removed).into_response())
}

pub async fn remove_one(
    State(storage): Shared,
    Path((bucket, name)): Located,
    caller: Caller,
) -> Result<Response, StorageError> {
    if storage.delete(&caller, &bucket, &[&name]).await?.is_empty() {
        return Err(StorageError::no_object());
    }
    Ok(message("Successfully deleted"))
}

// Reading

pub async fn read(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(query): Query<ReadQuery>,
    caller: Caller,
    request: Request,
) -> Result<Response, StorageError> {
    let object = storage.find(&caller, "storage.object.get_authenticated", &bucket, &name).await?;
    storage.serve(&bucket, &object, query, None, request).await
}

pub async fn read_public(
    State(storage): Shared,
    Path((bucket, name)): Located,
    Query(query): Query<ReadQuery>,
    request: Request,
) -> Result<Response, StorageError> {
    let object = storage.find_public("storage.object.get_public", &bucket, &name).await?;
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
    let object = storage.find(&Caller::service(), operation, &bucket, &name).await?;
    storage.serve(&bucket, &object, query, Some(grant.expires), request).await
}

pub async fn info(
    State(storage): Shared,
    Path((bucket, name)): Located,
    caller: Caller,
) -> Result<Response, StorageError> {
    let object = storage.find(&caller, "storage.object.info", &bucket, &name).await?;
    let size = object.metadata.as_ref().map(|metadata| &metadata["size"]);
    let body = json!({
        "id": object.id,
        "name": object.name,
        "version": object.version,
        "bucket_id": bucket,
        "size": size,
        "content_type": object.mime(),
        "cache_control": object.cache_control(),
        "etag": object.text("eTag"),
        "metadata": object.user_metadata,
        "last_modified": object.updated_at,
        "created_at": object.created_at,
    });
    Ok(Json(body).into_response())
}

pub async fn sign(
    State(storage): Shared,
    Path((bucket, name)): Located,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let seconds = expires_in(&body)?;
    let transform = match body.get("transform") {
        None => Transform::default(),
        Some(Value::Object(asked)) => {
            Transform::read("body/transform", |name| asked.get(name).cloned().into())?
        }
        Some(_) => return Err(StorageError::invalid("body/transform must be object")),
    };
    storage.find(&caller, "storage.object.sign", &bucket, &name).await?;
    let url = storage.signed_url(&bucket, &name, seconds, transform);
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
    let paths: Vec<&str> = body["paths"]
        .as_array()
        .ok_or_else(|| StorageError::invalid("body must have required property 'paths'"))?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut tx = storage.begin(&caller, "storage.object.sign_many").await?;
    let readable: Vec<String> = sqlx::query_scalar(
        "select name from storage.objects where bucket_id = $1 and name = any($2)",
    )
    .bind(&bucket)
    .bind(&paths)
    .fetch_all(&mut *tx)
    .await?;
    let answers = paths.iter().map(|path| {
        if readable.iter().any(|name| name == path) {
            let url = storage.signed_url(&bucket, path, seconds, Transform::default());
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
    let mut folder = required(&body, "prefix")?.trim_matches('/').to_owned();
    if !folder.is_empty() {
        folder.push('/');
    }
    let sort = &body["sortBy"];
    let descending = sort["order"].as_str() == Some("desc");
    let order = match (sort["column"].as_str().unwrap_or("name"), descending) {
        ("name", false) => "lower(name) collate \"C\"",
        ("name", true) => "lower(name) collate \"C\" desc",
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
    let sql = format!(
        "with found as (
           select substr(name, length($2) + 1) as rest, id, version, updated_at, created_at, last_accessed_at, metadata
           from storage.objects
           where bucket_id = $1 and starts_with(lower(name) collate \"C\", lower($2 || $3))
         ), entries as (
           select distinct split_part(rest, '/', 1) as name, null::uuid as id, null as version,
             null::timestamptz as updated_at, null::timestamptz as created_at,
             null::timestamptz as last_accessed_at, null::jsonb as metadata
           from found where strpos(rest, '/') > 0
           union all
           select rest, id, version, updated_at, created_at, last_accessed_at, metadata
           from found where strpos(rest, '/') = 0
         )
         select to_json(entries) from entries order by {order} limit $4 offset $5"
    );
    let mut tx = storage.begin(&caller, "storage.object.list").await?;
    let entries: Vec<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(&bucket)
        .bind(&folder)
        .bind(body["search"].as_str().unwrap_or_default())
        .bind(body["limit"].as_i64().unwrap_or(100).clamp(0, 1500))
        .bind(body["offset"].as_i64().unwrap_or(0).max(0))
        .fetch_all(&mut *tx)
        .await?;
    Ok(Json(entries).into_response())
}

impl Storage {
    /// The object, if `caller` may read it.
    pub async fn find(
        &self,
        caller: &Caller,
        operation: &str,
        bucket: &str,
        name: &str,
    ) -> Result<Object, StorageError> {
        let mut tx = self.begin(caller, operation).await?;
        let object = sqlx::query_as(
            "select id, name, version, metadata, user_metadata, created_at, updated_at
             from storage.objects where bucket_id = $1 and name = $2",
        )
        .bind(bucket)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        object.ok_or_else(StorageError::no_object)
    }

    /// The object, if anyone may read it.
    pub async fn find_public(
        &self,
        operation: &str,
        bucket: &str,
        name: &str,
    ) -> Result<Object, StorageError> {
        let service = Caller::service();
        let mut tx = self.begin(&service, operation).await?;
        let rules = Rules::of(bucket, &mut *tx).await?;
        drop(tx);
        if !rules.public {
            return Err(StorageError::no_bucket());
        }
        self.find(&service, operation, bucket, name).await
    }

    fn signed_url(&self, bucket: &str, name: &str, seconds: i64, transform: Transform) -> String {
        let now = Utc::now().timestamp();
        let mut claims = json!({
            "url": format!("{bucket}/{name}"), "scope": "download", "iat": now, "exp": now + seconds,
        });
        let (steps, format) = transform.claims();
        let service = if steps.is_some() { "render/image" } else { "object" };
        for (claim, value) in [("transformations", steps.as_deref()), ("format", format)] {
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
        let path = self.files.path(bucket, &object.name, object.version())?;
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
            let served = ServeFile::new(&path).oneshot(bare).await;
            let response = served.unwrap_or_else(|never| match never {});
            if response.status() == StatusCode::NOT_FOUND {
                tracing::error!(path = %path.display(), "contents are missing");
                return Err(StorageError::no_object());
            }
            response.map(HttpBody::new)
        };

        object.describe(&mut response, object.mime(), query, expires);
        Ok(response)
    }

    /// Takes a request's body as the target's new contents.
    async fn receive(&self, target: &Target<'_>, request: Request) -> Result<Uuid, StorageError> {
        // Before reading the body: a caller who may not write must not fill the disk trying.
        let rules = self.rehearse(target).await?;
        let mime = header(request.headers(), "content-type").map(str::to_owned);
        if mime.as_deref().is_some_and(|mime| mime.starts_with("multipart/form-data")) {
            return self.receive_form(target, &rules, request).await;
        }
        let description = Description {
            mime: mime.unwrap_or_else(|| "application/octet-stream".into()),
            cache_control: header(request.headers(), "cache-control").unwrap_or("no-cache").into(),
            user_metadata: header(request.headers(), "x-metadata").and_then(from_base64),
        };
        let contents = request.into_body().into_data_stream();
        self.write(target, &rules, description, contents).await
    }

    /// The form a browser sends: fields that describe the file, then the file.
    async fn receive_form(
        &self,
        target: &Target<'_>,
        rules: &Rules,
        request: Request,
    ) -> Result<Uuid, StorageError> {
        let bad = |e: &dyn std::fmt::Display| StorageError::invalid(e.to_string());
        let mut form = Multipart::from_request(request, &()).await.map_err(|e| bad(&e))?;
        let mut cache_control = "no-cache".to_owned();
        let mut user_metadata = None;
        while let Some(field) = form.next_field().await.map_err(|e| bad(&e))? {
            match (field.name(), field.file_name()) {
                (Some("cacheControl"), None) => {
                    let value = short_text(field).await?;
                    cache_control = format!("max-age={value}");
                }
                (Some("metadata"), None) => {
                    let value = short_text(field).await?;
                    user_metadata = serde_json::from_str(&value).ok();
                }
                (_, None) => {}
                (_, Some(_)) => {
                    let mime = field.content_type().unwrap_or("application/octet-stream");
                    let description =
                        Description { mime: mime.into(), cache_control, user_metadata };
                    return self.write(target, rules, description, field).await;
                }
            }
        }
        Err(StorageError::invalid("The form has no file"))
    }

    /// Fails as the write would, without writing.
    async fn rehearse(&self, target: &Target<'_>) -> Result<Rules, StorageError> {
        let mut tx = self.begin(&Caller::service(), "").await?;
        let rules = Rules::of(target.bucket, &mut *tx).await?;
        drop(tx);
        let mut tx = self.begin(target.caller, "storage.object.upload").await?;
        insert(&mut tx, target, Uuid::new_v4(), "", &json!({}), None).await?;
        tx.rollback().await?;
        Ok(rules)
    }

    async fn write<E: std::fmt::Display>(
        &self,
        target: &Target<'_>,
        rules: &Rules,
        description: Description,
        contents: impl Stream<Item = Result<bytes::Bytes, E>>,
    ) -> Result<Uuid, StorageError> {
        rules.check_mime(&description.mime)?;
        let limit = rules.size_limit(self.file_size_limit);
        let draft: Draft = self.files.draft(contents.fuse(), limit).await?;
        let metadata = json!({
            "eTag": draft.etag,
            "size": draft.size,
            "mimetype": description.mime,
            "cacheControl": description.cache_control,
            "lastModified": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            "contentLength": draft.size,
            "httpStatusCode": 200,
        });
        let version = Uuid::new_v4().to_string();
        let (bucket, name) = (target.bucket, target.name);

        let mut tx = self.begin(&Caller::service(), "storage.object.upload").await?;
        lock(&mut tx, [(bucket, name); 2]).await?;
        let replaced: Option<(Uuid, Option<String>)> = sqlx::query_as(
            "select id, version from storage.objects where bucket_id = $1 and name = $2",
        )
        .bind(bucket)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        crate::db::become_caller(&mut tx, target.caller).await?;
        let user_metadata = description.user_metadata.as_ref();
        let id = replaced.as_ref().map_or_else(Uuid::new_v4, |(id, _)| *id);
        insert(&mut tx, target, id, &version, &metadata, user_metadata).await?;
        self.files.keep(&draft, bucket, name, &version).await?;
        if let Err(error) = tx.commit().await {
            self.files.remove(bucket, name, &version).await;
            return Err(error.into());
        }
        if let Some((_, Some(old))) = replaced {
            self.files.remove(bucket, name, &old).await;
        }
        Ok(id)
    }

    /// Removes what the caller may remove of `names`, and says what that was.
    async fn delete(
        &self,
        caller: &Caller,
        bucket: &str,
        names: &[&str],
    ) -> Result<Vec<Value>, StorageError> {
        let mut tx = self.begin(caller, "storage.object.delete_many").await?;
        let removed: Vec<Value> = sqlx::query_scalar(
            "delete from storage.objects where bucket_id = $1 and name = any($2)
             returning to_jsonb(objects) - 'path_tokens'",
        )
        .bind(bucket)
        .bind(names)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        for object in &removed {
            let name = object["name"].as_str().unwrap_or_default();
            let version = object["version"].as_str().unwrap_or_default();
            self.files.remove(bucket, name, version).await;
        }
        Ok(removed)
    }
}

/// Asks for nothing back: that would need a policy to read, and a bucket may be for dropping files into only.
async fn insert(
    tx: &mut Transaction<'static, Postgres>,
    target: &Target<'_>,
    id: Uuid,
    version: &str,
    metadata: &Value,
    user_metadata: Option<&Value>,
) -> Result<(), sqlx::Error> {
    const INSERT: &str = "insert into storage.objects
        (id, bucket_id, name, owner, owner_id, version, metadata, user_metadata)
        values ($1, $2, $3, $4, $5, $6, $7, $8)";
    const UPSERT: &str = "insert into storage.objects
        (id, bucket_id, name, owner, owner_id, version, metadata, user_metadata)
        values ($1, $2, $3, $4, $5, $6, $7, $8)
        on conflict (bucket_id, name) do update set
          owner = excluded.owner, owner_id = excluded.owner_id, version = excluded.version,
          metadata = excluded.metadata, user_metadata = excluded.user_metadata, updated_at = now()";
    sqlx::query(if target.upsert { UPSERT } else { INSERT })
        .bind(id)
        .bind(target.bucket)
        .bind(target.name)
        .bind(target.owner.and_then(|owner| owner.parse::<Uuid>().ok()))
        .bind(target.owner)
        .bind(version)
        .bind(metadata)
        .bind(user_metadata)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// A form's field that describes the file; the file alone may be long.
async fn short_text(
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

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn from_base64(value: &str) -> Option<Value> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD.decode(value).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn http_date(at: DateTime<Utc>) -> String {
    at.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

/// Shown inline, these would run whatever an uploader put in them on the API's own origin.
fn runs_scripts(mime: &str) -> bool {
    let mime = mime.to_ascii_lowercase();
    mime.contains("html") || mime.contains("xml")
}
