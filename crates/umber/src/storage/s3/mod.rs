//! `/s3`: the protocol of Amazon's S3 over the same buckets and objects, for tools that speak nothing else.
//!
//! The configured key pair has a secret key's rights. A session acts as its user, as Supabase has it: any access key,
//! a publishable key as the secret, and the access token as the session token.

pub mod contents;
mod form;
mod parts;
pub(super) mod signature;
pub mod xml;

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{OriginalUri, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::{Map, Value, json};

use super::error::StorageError;
use super::files::{check_bucket_name, check_name};
use super::lifecycle::Problem;
use super::listing::{Cursor, PAGE};
use super::objects::{
    Description, MAX_HEADER, Object, ReadQuery, Target, content_encoding, header, is_among,
    runs_scripts, shown,
};
use super::resumable::{Refusal, apart};
use super::versions::{AT_ONCE, Doomed, Versioning};
use super::{Shared, Storage, buckets, lifecycle};
use crate::config::S3Key;
use crate::db::Caller;
use signature::{Claim, Signer};
use xml::{Node, Xml};

/// The most a request holds that is not a file.
const MAX_REQUEST: usize = 2 * 1024 * 1024;
/// What headers of the client's own begin with.
const META: &str = "x-amz-meta-";
/// To replace only what is there still.
const IF_MATCH: &str = "if-match";
/// How many of them one answer has. Python's client, and so the aws CLI, gives up at a hundred headers in all.
const MAX_LINES: usize = 64;

/// A request, once it is known whose it is.
struct Ask {
    parts: Parts,
    query: Vec<(String, String)>,
    caller: Caller,
    claim: Claim,
    signer: Signer,
}

impl Ask {
    fn header(&self, name: &str) -> Option<&str> {
        header(&self.parts.headers, name)
    }

    fn query(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    fn number(&self, name: &str) -> Result<Option<usize>, StorageError> {
        let number = self.query(name).map(|text| text.parse());
        number.transpose().map_err(|_| {
            StorageError::s3(400, "InvalidArgument", format!("{name} must be an integer"))
        })
    }

    /// Everything a request may ask for beside `its` own is something this server does not do, and must not pass over.
    fn only(&self, its: &[&str]) -> Result<(), StorageError> {
        const HEADERS: [&str; 16] = [
            "x-amz-content-sha256",
            "x-amz-date",
            "x-amz-security-token",
            "x-amz-decoded-content-length",
            "x-amz-trailer",
            "x-amz-metadata-directive",
            // Of these there are none to copy or to leave.
            "x-amz-tagging-directive",
            "x-amz-object-annotation-directive",
            "x-amz-mp-object-size",
            "x-amz-copy-source",
            "x-amz-copy-source-range",
            "x-amz-copy-source-if-match",
            "x-amz-copy-source-if-none-match",
            "x-amz-copy-source-if-unmodified-since",
            "x-amz-user-agent",
            "x-amz-cf-id",
        ];
        /// What an object has no place for.
        const UNKEPT: [&str; 3] = ["content-disposition", "content-language", "expires"];
        // Harmless in the only form tools send of themselves.
        const USUAL: [(&str, &str); 2] =
            [("x-amz-acl", "private"), ("x-amz-storage-class", "STANDARD")];
        let ours = |name: &str| name.starts_with("X-Amz-") || name == "x-id" || its.contains(&name);
        let query = self.query.iter().map(|(name, _)| name.as_str()).find(|name| !ours(name));
        // Passed over, it would be as if nothing had been asked.
        if self.parts.headers.contains_key(IF_MATCH) && self.header(IF_MATCH).is_none() {
            return Err(StorageError::s3(
                400,
                "InvalidArgument",
                "The value of If-Match is not valid",
            ));
        }
        let method = &self.parts.method;
        let writes = !matches!(*method, Method::GET | Method::HEAD);
        // Clients ask for the first two of themselves, and do without an answer.
        let checked = |name: &str| match name {
            "x-amz-checksum-mode" => *method == Method::GET,
            "x-amz-checksum-algorithm" => *method == Method::POST,
            "x-amz-checksum-type" => {
                *method == Method::POST
                    && ["COMPOSITE", "FULL_OBJECT"].map(Some).contains(&self.header(name))
            }
            "x-amz-sdk-checksum-algorithm" => {
                self.header(name).is_some_and(|kind| contents::Kind::named(kind).is_some())
            }
            _ => name.starts_with("x-amz-checksum-") && contents::Kind::of(name).is_some(),
        };
        // To replace only what is there still, or something else than what was seen.
        let conditional = |name: &str| {
            name == IF_MATCH || name == "if-none-match" && self.header(name) != Some("*")
        };
        let known = |name: &str| {
            !name.starts_with("x-amz-")
                && !(writes && (conditional(name) || UNKEPT.contains(&name)))
                || HEADERS.contains(&name)
                || its.contains(&name)
                || name.starts_with(META)
                || checked(name)
                || USUAL
                    .iter()
                    .any(|(usual, value)| *usual == name && self.header(name) == Some(value))
        };
        let head = self.parts.headers.keys().map(HeaderName::as_str).find(|name| !known(name));
        match query.or(head) {
            Some(what) => {
                let message = format!("{what} implies functionality that is not implemented");
                Err(StorageError::s3(501, "NotImplemented", message))
            }
            None => Ok(()),
        }
    }

    async fn body(&self, body: Body) -> Result<Vec<u8>, StorageError> {
        let contents = contents::read(&self.parts.headers, &self.claim, self.signer.clone(), body)?;
        contents::read_all(contents, MAX_REQUEST).await
    }

    fn target<'a>(&'a self, bucket: &'a str, name: &'a str, operation: &'static str) -> Target<'a> {
        // Until it is asked otherwise a write replaces, as in S3.
        let upsert = self.header("if-none-match") != Some("*");
        let owner = self.caller.user_id();
        let over = self.header(IF_MATCH);
        Target { caller: &self.caller, owner, bucket, name, upsert, over, operation }
    }

    /// What the headers say of the contents.
    fn description(&self) -> Result<Description, StorageError> {
        let own = self.parts.headers.iter().filter_map(|(name, value)| {
            let name = name.as_str().strip_prefix(META)?;
            Some((name.to_owned(), value.to_str().ok()?.into()))
        });
        let own: Map<String, Value> = own.collect();
        let said = |name, usual: &str| self.header(name).unwrap_or(usual).to_owned();
        let description = Description {
            mime: said("content-type", "application/octet-stream"),
            cache_control: said("cache-control", "no-cache"),
            encoding: content_encoding(&said("content-encoding", ""))?,
            robots: None,
            user_metadata: (!own.is_empty()).then_some(Value::Object(own)),
        };
        // It is kept for as long as an upload is unfinished, and goes back out as headers.
        let size = serde_json::to_string(&description).map_or(0, |text| text.len());
        if size > MAX_HEADER {
            let message = "Your metadata headers exceed the maximum allowed metadata size";
            return Err(StorageError::s3(400, "MetadataTooLarge", message));
        }
        Ok(description)
    }
}

pub async fn root(State(storage): Shared, request: Request) -> Response {
    answer(&storage, "", "", request).await
}

pub async fn bucket(
    State(storage): Shared,
    Path(bucket): Path<String>,
    request: Request,
) -> Response {
    answer(&storage, &bucket, "", request).await
}

pub async fn object(
    State(storage): Shared,
    Path((bucket, name)): Path<(String, String)>,
    request: Request,
) -> Response {
    answer(&storage, &bucket, &name, request).await
}

async fn answer(storage: &Arc<Storage>, bucket: &str, name: &str, request: Request) -> Response {
    storage.s3(bucket, name, request).await.unwrap_or_else(|error| {
        let error = match error.code {
            "ResourceNotEmpty" => StorageError { code: "BucketNotEmpty", ..error },
            // Only a caller who asked not to replace hears of it.
            "KeyAlreadyExists" => StorageError::precondition(),
            _ => error,
        };
        let mut xml = Xml::new("Error");
        let resource = [bucket, name].join("/");
        xml.tag("Resource", resource.trim_end_matches('/')).tag("Code", error.code);
        xml.tag("Message", &error.message);
        let status = StatusCode::from_u16(error.status).unwrap_or(error.http);
        (status, document(xml.end("Error"))).into_response()
    })
}

fn document(xml: String) -> ([(HeaderName, &'static str); 1], String) {
    ([(header::CONTENT_TYPE, "application/xml; charset=utf-8")], xml)
}

fn moment(at: Option<DateTime<Utc>>) -> String {
    at.unwrap_or_default().to_rfc3339_opts(SecondsFormat::Millis, true)
}

impl From<Refusal> for StorageError {
    fn from(refusal: Refusal) -> Self {
        match refusal.status {
            StatusCode::PAYLOAD_TOO_LARGE => Self::too_large(),
            StatusCode::NOT_FOUND => Self::s3(404, "NoSuchUpload", "Upload not found"),
            StatusCode::INTERNAL_SERVER_ERROR => Self::s3(500, "InternalError", refusal.message),
            // Clients come back after this one by themselves.
            _ => Self::s3(503, "SlowDown", refusal.message.trim()),
        }
    }
}

impl Storage {
    fn s3_key(&self) -> Result<&S3Key, StorageError> {
        self.s3.as_ref().ok_or_else(|| {
            let message = "S3 is off: it needs UMBER_S3_ACCESS_KEY_ID and \
                           UMBER_S3_SECRET_ACCESS_KEY to be set";
            StorageError::s3(501, "NotImplemented", message)
        })
    }

    /// Who signed, given what says whether whoever has a secret did.
    fn whose(
        &self,
        claim: &Claim,
        key: &S3Key,
        check: impl Fn(&str) -> Result<Option<Signer>, StorageError>,
    ) -> Result<(Caller, Signer), StorageError> {
        let (caller, signer) = match &claim.session {
            Some(token) => {
                let mut signer = None;
                for key in &self.publishable_keys {
                    signer = signer.or(check(key)?);
                }
                // Checked last, so that nobody finds out about a token by asking.
                let claims = signer.is_some().then(|| self.jwt.verify::<Value>(token));
                let expired =
                    |_| StorageError::s3(400, "ExpiredToken", "The provided token is not valid");
                (claims.transpose().map_err(expired)?.map(Caller::from_claims), signer)
            }
            None if key.id == claim.access_key => (Some(Caller::service()), check(&key.secret)?),
            _ => {
                let message = "The access key ID you provided does not exist in our records.";
                return Err(StorageError::s3(403, "InvalidAccessKeyId", message));
            }
        };
        caller.zip(signer).ok_or_else(signature::mismatch)
    }

    /// Refuses a request that nobody with a secret key's rights can have signed, before what it holds has come to say
    /// who did.
    pub fn check_signer(&self, parts: &Parts, service: &str) -> Result<(), StorageError> {
        let key = self.s3_key()?;
        let claim = Claim::read(parts, &[], service, Some(""))?;
        let known = match &claim.session {
            Some(token) => {
                let claims = self.jwt.verify::<Value>(token);
                claims.is_ok_and(|claims| claims["role"] == "service_role")
            }
            None => key.id == claim.access_key,
        };
        if known { Ok(()) } else { Err(signature::mismatch()) }
    }

    /// Whose a request to `service` is, if it is signed. `hash` is that of its contents, if they are here.
    pub fn signer(
        &self,
        parts: &Parts,
        query: &[(String, String)],
        service: &str,
        hash: Option<&str>,
    ) -> Result<(Caller, Claim, Signer), StorageError> {
        let key = self.s3_key()?;
        let path = parts.extensions.get::<OriginalUri>().map_or(&parts.uri, |uri| &uri.0);
        // A proxy may have taken the first part of the address away.
        let path = format!("{}{}", self.path.trim_end_matches("/storage/v1"), path.path());
        let claim = Claim::read(parts, query, service, hash)?;
        let host = header(&parts.headers, "host").unwrap_or_default();
        let hosts = [host, self.host.as_str()];
        let check = |secret: &str| claim.check(parts, &path, query, secret, &hosts);
        let (caller, signer) = self.whose(&claim, key, check)?;
        Ok((caller, claim, signer))
    }

    fn signed(&self, request: Request) -> Result<(Ask, Body), StorageError> {
        let (mut parts, body) = request.into_parts();
        let query = signature::pairs(parts.uri.query().unwrap_or_default());
        let (caller, claim, signer) = self.signer(&parts, &query, "s3", None)?;
        // A signed address says in its query what a request says in its headers. Not so of the checksum of an empty body,
        // which clients put there while there is no other.
        let (heads, query): (Vec<_>, _) =
            query.into_iter().partition(|(name, _)| name.starts_with("x-amz-"));
        for (name, value) in heads.iter().filter(|(name, sum)| !contents::is_of_nothing(name, sum))
        {
            let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), value.parse()) else {
                let message = format!("The value of {name} is not valid");
                return Err(StorageError::s3(400, "InvalidArgument", message));
            };
            parts.headers.entry(name).or_insert(value);
        }
        Ok((Ask { parts, query, caller, claim, signer }, body))
    }

    async fn s3(
        self: &Arc<Self>,
        bucket: &str,
        name: &str,
        request: Request,
    ) -> Result<Response, StorageError> {
        if request.method() == Method::POST && name.is_empty() && form::is_one(&request) {
            check_bucket_name(bucket)?;
            return self.s3_form(bucket, request).await;
        }
        let (ask, body) = self.signed(request)?;
        let has = |query: &str| ask.query(query).is_some();
        let state = || State(self.clone());
        let path = || Path(bucket.to_owned());
        let caller = || ask.caller.clone();
        let method = ask.parts.method.clone();
        if bucket.is_empty() {
            ask.only(&[])?;
            return match method {
                Method::GET => self.s3_buckets(&ask).await,
                _ => Err(not_allowed()),
            };
        }
        check_bucket_name(bucket)?;
        if name.is_empty() {
            return match method {
                Method::GET if has("location") => {
                    ask.only(&["location"])?;
                    buckets::get(state(), path(), caller()).await?;
                    let mut xml = Xml::new("LocationConstraint");
                    xml.text(&self.s3_region);
                    Ok(document(xml.end("LocationConstraint")).into_response())
                }
                Method::GET if has("versioning") => {
                    ask.only(&["versioning"])?;
                    let mut xml = Xml::new("VersioningConfiguration");
                    match self.versioning(&ask.caller, bucket).await? {
                        Versioning::Disabled => {}
                        Versioning::Enabled => drop(xml.tag("Status", "Enabled")),
                        Versioning::Suspended => drop(xml.tag("Status", "Suspended")),
                    }
                    xml.tag("MfaDelete", "Disabled");
                    Ok(document(xml.end("VersioningConfiguration")).into_response())
                }
                Method::GET if has("lifecycle") => {
                    ask.only(&["lifecycle"])?;
                    let operation = "storage.s3.bucket.get_lifecycle";
                    let kept = self.lifecycle(&ask.caller, operation, bucket).await?;
                    Ok(document(lifecycle_said(&kept)).into_response())
                }
                Method::PUT if has("lifecycle") => {
                    ask.only(&["lifecycle"])?;
                    let asked = lifecycle_asked(&ask.body(body).await?)?;
                    let operation = "storage.s3.bucket.put_lifecycle";
                    self.set_lifecycle(&ask.caller, operation, bucket, Some(&asked)).await?;
                    Ok(StatusCode::OK.into_response())
                }
                Method::DELETE if has("lifecycle") => {
                    ask.only(&["lifecycle"])?;
                    let operation = "storage.s3.bucket.delete_lifecycle";
                    self.set_lifecycle(&ask.caller, operation, bucket, None).await?;
                    Ok(StatusCode::NO_CONTENT.into_response())
                }
                Method::GET if has("uploads") => self.s3_uploads(&ask, bucket).await,
                Method::GET => self.s3_list(&ask, bucket).await,
                Method::HEAD => {
                    ask.only(&[])?;
                    buckets::get(state(), path(), caller()).await?;
                    Ok([("x-amz-bucket-region", self.s3_region.clone())].into_response())
                }
                Method::PUT => {
                    ask.only(&[])?;
                    let asked = ask.body(body).await?;
                    if !asked.is_empty() {
                        // It may name a region, which there is one of.
                        let (own, _) = xml::read(&asked, "CreateBucketConfiguration", "")?;
                        let mut own = own.iter().map(|(name, _)| name);
                        if let Some(what) = own.find(|name| *name != "LocationConstraint") {
                            return Err(not_implemented(what));
                        }
                    }
                    let asked = Ok(axum::Json(json!({ "id": bucket, "name": bucket })));
                    buckets::create(state(), caller(), asked).await?;
                    Ok([(header::LOCATION, format!("/{bucket}"))].into_response())
                }
                Method::DELETE => {
                    ask.only(&[])?;
                    buckets::delete(state(), path(), caller()).await?;
                    Ok(StatusCode::NO_CONTENT.into_response())
                }
                Method::POST if has("delete") => {
                    ask.only(&["delete"])?;
                    let asked = ask.body(body).await?;
                    self.s3_delete(&ask, bucket, &asked).await
                }
                _ => Err(not_allowed()),
            };
        }
        let own = || (self.clone(), bucket.to_owned(), name.to_owned());
        match method {
            Method::GET if has("uploadId") => self.s3_parts(&ask, bucket, name).await,
            Method::GET if has("tagging") => {
                ask.only(&["tagging"])?;
                self.find(&ask.caller, "storage.s3.object.get_tagging", (bucket, name), None)
                    .await?;
                let mut xml = Xml::new("Tagging");
                xml.open("TagSet").close("TagSet");
                Ok(document(xml.end("Tagging")).into_response())
            }
            Method::GET | Method::HEAD => self.s3_read(ask, bucket, name).await,
            Method::PUT if has("uploadId") => {
                let (storage, bucket, name) = own();
                apart(async move { storage.s3_put_part(ask, &bucket, &name, body).await }).await
            }
            Method::PUT if ask.header("x-amz-copy-source").is_some() => {
                self.s3_copy(&ask, bucket, name).await
            }
            Method::PUT => self.s3_put(ask, bucket, name, body).await,
            Method::POST if has("uploads") => self.s3_begin(&ask, bucket, name).await,
            Method::POST if has("uploadId") => {
                let (storage, bucket, name) = own();
                apart(async move { storage.s3_complete(ask, &bucket, &name, body).await }).await
            }
            Method::DELETE if has("uploadId") => self.s3_abort(&ask, bucket, name).await,
            Method::DELETE => {
                ask.only(&[])?;
                let operation = "storage.s3.object.delete";
                let names = [name.to_owned(), as_folder(name)];
                let names = [&*names[0], &*names[1]];
                let doomed = Doomed { names: names.to_vec(), ..Doomed::default() };
                let gone = self.delete(&ask.caller, operation, bucket, &doomed).await?;
                if gone.is_empty() {
                    self.rules(bucket).await?;
                    if !self.s3_left(bucket, &names).await?.is_empty() {
                        return Err(StorageError::denied("Access Denied"));
                    }
                }
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            _ => Err(not_allowed()),
        }
    }

    async fn versioning(&self, caller: &Caller, bucket: &str) -> Result<Versioning, StorageError> {
        let kept = "select versioning_status from storage.buckets where id = $1";
        let mut tx = self.begin(caller, "storage.s3.bucket.get_versioning").await?;
        let kept = sqlx::query_scalar(kept).bind(bucket).fetch_optional(&mut *tx).await?;
        kept.ok_or_else(StorageError::no_bucket)
    }

    async fn s3_buckets(&self, ask: &Ask) -> Result<Response, StorageError> {
        let mut tx = self.begin(&ask.caller, "storage.s3.bucket.list").await?;
        let buckets: Vec<(String, DateTime<Utc>)> =
            sqlx::query_as("select name, created_at from storage.buckets order by name")
                .fetch_all(&mut *tx)
                .await?;
        let mut xml = Xml::new("ListAllMyBucketsResult");
        xml.open("Buckets");
        for (name, at) in buckets {
            xml.open("Bucket")
                .tag("Name", name)
                .tag("CreationDate", moment(Some(at)))
                .close("Bucket");
        }
        xml.close("Buckets");
        Ok(document(xml.end("ListAllMyBucketsResult")).into_response())
    }

    async fn s3_list(&self, ask: &Ask, bucket: &str) -> Result<Response, StorageError> {
        let second = ask.query("list-type") == Some("2");
        ask.only(&[
            "list-type",
            "delimiter",
            "encoding-type",
            "max-keys",
            "prefix",
            if second { "continuation-token" } else { "marker" },
            if second { "start-after" } else { "marker" },
            "fetch-owner",
        ])?;
        let encode = match ask.query("encoding-type") {
            None => false,
            Some("url") => true,
            Some(_) => {
                return Err(StorageError::s3(
                    400,
                    "InvalidArgument",
                    "Invalid Encoding Method specified in Request",
                ));
            }
        };
        let said = |text: &str| {
            if encode { utf8_percent_encode(text, KEY).to_string() } else { text.to_owned() }
        };
        let asked = |name| ask.query(name).unwrap_or_default();
        let (prefix, delimiter) = (asked("prefix"), asked("delimiter"));
        let limit = ask.number("max-keys")?.unwrap_or(PAGE).min(PAGE);
        let token = ask.query("continuation-token").filter(|_| second);
        let from = match token {
            Some(token) => {
                let after = Cursor::read(token)?.after;
                Cursor { after, ..Cursor::default() }
            }
            None => Cursor {
                after: asked(if second { "start-after" } else { "marker" }).into(),
                ..Cursor::default()
            },
        };
        // Policies decide what is there to be seen; that a bucket is not there at all may be known.
        self.rules(bucket).await?;
        let operation = "storage.s3.object.list";
        let page =
            self.page(&ask.caller, operation, bucket, (prefix, delimiter), from, limit).await?;
        let mut xml = Xml::new("ListBucketResult");
        xml.tag("Name", bucket).tag("Prefix", said(prefix)).tag("MaxKeys", limit);
        if !delimiter.is_empty() {
            xml.tag("Delimiter", said(delimiter));
        }
        if encode {
            xml.tag("EncodingType", "url");
        }
        xml.tag("IsTruncated", page.next.is_some());
        if second {
            xml.tag("KeyCount", page.folders.len() + page.objects.len());
            if let Some(token) = token {
                xml.tag("ContinuationToken", token);
            }
            if let Some(start) = ask.query("start-after") {
                xml.tag("StartAfter", said(start));
            }
            if let Some(next) = &page.next {
                xml.tag("NextContinuationToken", next.written());
            }
        } else {
            xml.tag("Marker", said(asked("marker")));
            if let Some(next) = &page.next {
                xml.tag("NextMarker", said(&next.after));
            }
        }
        for object in &page.objects {
            let metadata = object.metadata.clone().unwrap_or_default();
            xml.open("Contents").tag("Key", said(&object.name));
            xml.tag("LastModified", moment(object.updated_at));
            xml.tag("ETag", metadata["eTag"].as_str().unwrap_or_default());
            xml.tag("Size", metadata["size"].as_u64().unwrap_or_default());
            xml.tag("StorageClass", "STANDARD").close("Contents");
        }
        for folder in &page.folders {
            xml.open("CommonPrefixes").tag("Prefix", said(&folder.name)).close("CommonPrefixes");
        }
        Ok(document(xml.end("ListBucketResult")).into_response())
    }

    /// Which of them are still there, whoever may see them.
    async fn s3_left(&self, bucket: &str, names: &[&str]) -> Result<Vec<String>, StorageError> {
        let mut tx = self.begin(&Caller::service(), "").await?;
        let left = sqlx::query_scalar(
            "select name from storage.objects
             where bucket_id = $1 and name collate \"C\" = any($2) and archived_at is null and not is_delete_marker",
        );
        Ok(left.bind(bucket).bind(names).fetch_all(&mut *tx).await?)
    }

    /// What the caller may not delete is an error; what is not there is as good as deleted.
    async fn s3_delete(
        &self,
        ask: &Ask,
        bucket: &str,
        asked: &[u8],
    ) -> Result<Response, StorageError> {
        let (own, objects) = xml::read(asked, "Delete", "Object")?;
        let quiet = own.iter().any(|(name, value)| name == "Quiet" && value.trim() == "true");
        let mut names = vec![];
        for object in &objects {
            for (field, value) in object {
                match field.as_str() {
                    "Key" => names.push(value.as_str()),
                    _ => return Err(not_implemented(field)),
                }
            }
        }
        if names.is_empty() || names.len() > AT_ONCE {
            let message = format!("The request must name 1 to {AT_ONCE} objects");
            return Err(StorageError::s3(400, "MalformedXML", message));
        }
        self.rules(bucket).await?;
        let folders: Vec<_> = names.iter().map(|name| as_folder(name)).collect();
        let all: Vec<_> = names.iter().copied().chain(folders.iter().map(String::as_str)).collect();
        let doomed = Doomed { names: all.clone(), ..Doomed::default() };
        self.delete(&ask.caller, "storage.s3.object.delete_many", bucket, &doomed).await?;
        let left = self.s3_left(bucket, &all).await?;
        let mut xml = Xml::new("DeleteResult");
        for (name, folder) in names.into_iter().zip(&folders) {
            if left.iter().any(|it| it == name || it == folder) {
                xml.open("Error").tag("Key", name).tag("Code", "AccessDenied");
                xml.tag("Message", "Access Denied").close("Error");
            } else if !quiet {
                xml.open("Deleted").tag("Key", name).close("Deleted");
            }
        }
        Ok(document(xml.end("DeleteResult")).into_response())
    }

    async fn s3_read(
        &self,
        mut ask: Ask,
        bucket: &str,
        name: &str,
    ) -> Result<Response, StorageError> {
        const ANSWERED: [(&str, HeaderName); 6] = [
            ("response-cache-control", header::CACHE_CONTROL),
            ("response-content-disposition", header::CONTENT_DISPOSITION),
            ("response-content-encoding", header::CONTENT_ENCODING),
            ("response-content-language", header::CONTENT_LANGUAGE),
            ("response-content-type", header::CONTENT_TYPE),
            ("response-expires", header::EXPIRES),
        ];
        ask.only(&ANSWERED.each_ref().map(|(name, _)| *name))?;
        let reads = ask.parts.method == Method::GET;
        let operation = if reads { "storage.s3.object.get" } else { "storage.s3.object.info" };
        let object = self.find(&ask.caller, operation, (bucket, name), None).await?;
        let mut request = Request::new(Body::empty());
        // Asked with an entity tag, that alone counts.
        let seen =
            ask.header("if-modified-since").filter(|_| ask.header("if-none-match").is_none());
        let seen = seen.and_then(|seen| DateTime::parse_from_rfc2822(seen).ok());
        if seen.is_some_and(|seen| object.updated_at.timestamp() <= seen.timestamp()) {
            let etag = HeaderValue::from_str(object.etag()).ok();
            ask.parts.headers.extend(etag.map(|etag| (header::IF_NONE_MATCH, etag)));
        }
        *request.method_mut() = ask.parts.method.clone();
        *request.headers_mut() = ask.parts.headers.clone();
        let mut response = self.serve(bucket, &object, ReadQuery::default(), None, request).await?;
        if response.status() == StatusCode::RANGE_NOT_SATISFIABLE {
            return Err(StorageError::s3(
                416,
                "InvalidRange",
                "The requested range is not satisfiable",
            ));
        }
        let headers = response.headers_mut();
        // Clients refuse an answer whose head is too long, so what does not fit is only counted, as in S3.
        let (mut left, mut lines, mut unsaid) = (MAX_HEADER, MAX_LINES, 0);
        let own = object.user_metadata.as_ref().and_then(Value::as_object);
        for (name, value) in own.into_iter().flatten() {
            let value = value.as_str().filter(|value| value.is_ascii()).unwrap_or("\u{7f}");
            let size = META.len() + name.len() + value.len();
            let name = HeaderName::try_from(format!("{META}{}", name.to_ascii_lowercase()));
            match (name, HeaderValue::from_str(value)) {
                (Ok(name), Ok(value)) if size <= left && lines > 0 => {
                    lines -= 1;
                    left -= size;
                    headers.insert(name, value);
                }
                _ => unsaid += 1,
            }
        }
        if unsaid > 0 {
            headers.insert("x-amz-missing-meta", unsaid.into());
        }
        for (asked, name) in ANSWERED {
            // Signed, so it is whoever has the key who says so.
            if let Some(value) =
                ask.query(asked).and_then(|value| HeaderValue::from_str(value).ok())
            {
                headers.insert(name, value);
            }
        }
        // It may be another type by now.
        if runs_scripts(header(headers, "content-type").unwrap_or_default()) {
            headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
        }
        Ok(response)
    }

    async fn s3_put(
        &self,
        ask: Ask,
        bucket: &str,
        name: &str,
        body: Body,
    ) -> Result<Response, StorageError> {
        ask.only(&[IF_MATCH])?;
        let length = contents::length(&ask.parts.headers)?;
        let folder = as_folder(name);
        let name = if length == 0 { &folder } else { name };
        check_name(name)?;
        let description = ask.description()?;
        let contents = contents::read(&ask.parts.headers, &ask.claim, ask.signer.clone(), body)?;
        let target = ask.target(bucket, name, "storage.s3.upload");
        let shown = shown(&description.mime, Some(length), description.encoding.as_deref());
        let written = self.write(&target, description, shown, contents).await?;
        Ok([(header::ETAG, written.etag)].into_response())
    }

    /// The object a copy is of.
    async fn s3_source(&self, ask: &Ask) -> Result<(String, Object), StorageError> {
        let source = ask.header("x-amz-copy-source").unwrap_or_default();
        if source.contains('?') {
            return Err(StorageError::s3(501, "NotImplemented", "Versions are not implemented"));
        }
        let source = percent_decode_str(source).decode_utf8_lossy();
        let (bucket, name) = source.trim_start_matches('/').split_once('/').ok_or_else(|| {
            StorageError::s3(
                400,
                "InvalidArgument",
                "Copy Source must mention the source bucket and key",
            )
        })?;
        check_bucket_name(bucket)?;
        let object = self.find(&ask.caller, "storage.s3.object.copy", (bucket, name), None).await?;
        check_conditions(&ask.parts.headers, COPIED, &object)?;
        Ok((bucket.to_owned(), object))
    }

    async fn s3_copy(&self, ask: &Ask, bucket: &str, name: &str) -> Result<Response, StorageError> {
        ask.only(&[IF_MATCH])?;
        check_name(name)?;
        let (from, source) = self.s3_source(ask).await?;
        let description = match ask.header("x-amz-metadata-directive").unwrap_or("COPY") {
            "REPLACE" => {
                let robots = source.description().robots;
                Description { robots, ..ask.description()? }
            }
            "COPY" if (&*from, &*source.name) == (bucket, name) => {
                let message = "This copy request is illegal because it is trying to copy an object to itself \
                               without changing the object's metadata";
                return Err(StorageError::s3(400, "InvalidRequest", message));
            }
            "COPY" => source.description(),
            _ => {
                return Err(StorageError::s3(
                    400,
                    "InvalidArgument",
                    "Unknown metadata directive.",
                ));
            }
        };
        let contents = self.files.open((&from, &source.name, source.version()), None).await?;
        let target = ask.target(bucket, name, "storage.s3.object.copy");
        let known = source.metadata.clone().unwrap_or_default();
        let written = self.write(&target, description, known, contents).await?;
        let mut xml = Xml::new("CopyObjectResult");
        xml.tag("ETag", written.etag).tag("LastModified", moment(Some(Utc::now())));
        Ok(document(xml.end("CopyObjectResult")).into_response())
    }
}

/// What S3 clients encode in a key when asked to: all but what every address may hold as it is.
const KEY: &percent_encoding::AsciiSet =
    &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

/// Tools make a folder by an empty object that ends in a slash, which has a name of its own here.
fn as_folder(name: &str) -> String {
    let placeholder = if name.ends_with('/') { ".emptyFolderPlaceholder" } else { "" };
    format!("{name}{placeholder}")
}

/// The rules in the words of REST, which are these with a small first letter.
fn lifecycle_asked(asked: &[u8]) -> Result<Value, StorageError> {
    fn value(node: Node) -> Result<Value, StorageError> {
        if node.within.is_empty() {
            return Ok(node.text.into());
        }
        let mut fields = Map::new();
        for node in node.within {
            let mut name = node.name.replace("ID", "id");
            if let Some(first) = name.get_mut(..1) {
                first.make_ascii_lowercase();
            }
            if fields.insert(name, value(node)?).is_some() {
                return Err(xml::malformed());
            }
        }
        Ok(fields.into())
    }
    let rules = xml::tree(asked, "LifecycleConfiguration")?.within;
    if rules.iter().any(|it| it.name != "Rule") {
        return Err(xml::malformed());
    }
    let rules = rules.into_iter().map(value).collect::<Result<Vec<_>, _>>()?;
    lifecycle::read(&json!({ "rules": rules })).map_err(|problem| {
        let (code, message) = match problem {
            Problem::Malformed(message) => ("MalformedXML", message),
            Problem::Argument(message) => ("InvalidArgument", message),
            Problem::Request(message) => ("InvalidRequest", message),
        };
        StorageError::s3(400, code, message)
    })
}

fn lifecycle_said(kept: &Value) -> String {
    let mut xml = Xml::new("LifecycleConfiguration");
    for rule in kept["rules"].as_array().into_iter().flatten() {
        let said = |value: &Value| value.as_str().unwrap_or_default().to_owned();
        xml.open("Rule").tag("ID", said(&rule["id"])).tag("Status", said(&rule["status"]));
        xml.tag("Filter", "").open("NoncurrentVersionExpiration");
        let expiration = &rule["noncurrentVersionExpiration"];
        xml.tag("NoncurrentDays", &expiration["noncurrentDays"]);
        if let Some(newer) = expiration.get("newerNoncurrentVersions") {
            xml.tag("NewerNoncurrentVersions", newer);
        }
        xml.close("NoncurrentVersionExpiration").close("Rule");
    }
    xml.end("LifecycleConfiguration")
}

fn not_implemented(what: &str) -> StorageError {
    StorageError::s3(501, "NotImplemented", format!("{what} is not implemented"))
}

fn not_allowed() -> StorageError {
    let message = "The specified method is not allowed against this resource.";
    StorageError::s3(405, "MethodNotAllowed", message)
}

/// What the conditions on the source of a copy begin with.
const COPIED: &str = "x-amz-copy-source-";

/// Whether the client may have the object. That it has it already is for [`Storage::serve`] to say, except of a copy.
pub fn check_conditions(
    headers: &HeaderMap,
    prefix: &str,
    object: &Object,
) -> Result<(), StorageError> {
    let said = |name| header(headers, &format!("{prefix}{name}"));
    let same = |seen: &str| is_among(object.etag(), seen);
    let since = said("if-unmodified-since");
    let since = since.and_then(|since| DateTime::parse_from_rfc2822(since).ok());
    let changed = since.is_some_and(|since| object.updated_at.timestamp() > since.timestamp());
    let changed = said("if-match").map_or(changed, |seen| !same(seen));
    let had = prefix == COPIED && said("if-none-match").is_some_and(same);
    if changed || had { Err(StorageError::precondition()) } else { Ok(()) }
}
