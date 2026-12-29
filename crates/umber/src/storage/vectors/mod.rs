//! `/vector`: buckets of vectors to search for the nearest, as Amazon's S3 Vectors has them, each index in a table of
//! pgvector's.
//!
//! For secret keys alone, as in Supabase: policies have no say here.

mod filter;

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{AssertSqlSafe, Postgres, QueryBuilder, Row, Transaction};

use super::error::StorageError;
use super::s3::contents::{read_all, unframed};
use super::s3::signature::{self, hex};
use super::{Shared, Storage, number, switch, text, texts};
use crate::db::Caller;

/// What Amazon's clients sign for.
const SERVICE: &str = "s3vectors";
/// As much as the largest list of vectors takes.
pub const MAX_REQUEST: usize = 20 * 1024 * 1024;
/// More could not be searched by an index of pgvector's.
const MAX_DIMENSION: i64 = 4000;
const MAX_PUT: usize = 500;
const MAX_GET: usize = 100;
/// UTF-16 units, as JavaScript counts.
const MAX_KEY: usize = 1024;
const MAX_METADATA: usize = 40 * 1024;
const MAX_FILTERABLE: usize = 2048;
const MAX_FIELDS: usize = 50;
const MAX_LIST: i64 = 500;
const MAX_VECTORS: i64 = 1000;
const MAX_NEAREST: i64 = 100;
const MAX_SEGMENTS: i64 = 16;

pub async fn act(
    State(storage): Shared,
    Path(action): Path<String>,
    request: Request,
) -> Result<Response, StorageError> {
    let answer = storage.vectors(&action, request).await;
    // Unlike the rest of this service, HTTP says the real status.
    answer.map_err(|error| StorageError {
        http: StatusCode::from_u16(error.status).unwrap_or(error.http),
        ..error
    })
}

/// The table of an index, and what is to know to read it.
struct Index {
    table: String,
    metric: String,
    /// The fields nothing is searched by.
    hidden: Vec<String>,
}

type Tx = Transaction<'static, Postgres>;

impl Storage {
    async fn vectors(
        self: &Arc<Self>,
        action: &str,
        request: Request,
    ) -> Result<Response, StorageError> {
        let (mut parts, body) = request.into_parts();
        let is_signed = signature::is_signed(&parts.headers);
        if is_signed {
            self.check_signer(&parts, SERVICE)?;
        } else {
            allowed(&Caller::from_request_parts(&mut parts, self).await?)?;
        }
        let (size, promised) = ((0, MAX_REQUEST as u64), HeaderMap::new());
        let bytes = unframed(&promised, size, body.into_data_stream())?;
        let bytes = read_all(bytes, MAX_REQUEST).await?;
        if is_signed {
            allowed(&self.signer_of(&parts, &bytes)?)?;
        }
        let body: Value = serde_json::from_slice(&bytes).map_err(|_| {
            StorageError::invalid(
                "Body is not valid JSON but content-type is set to 'application/json'",
            )
        })?;
        let mut tx = self.begin(&Caller::service(), "").await?;
        let answer = match action {
            "CreateVectorBucket" => create_bucket(&mut tx, &body).await?,
            "GetVectorBucket" => get_bucket(&mut tx, &body).await?,
            "ListVectorBuckets" => list_buckets(&mut tx, &body).await?,
            "DeleteVectorBucket" => delete_bucket(&mut tx, &body).await?,
            "CreateIndex" => create_index(&mut tx, &body).await?,
            "GetIndex" => get_index(&mut tx, &body).await?,
            "ListIndexes" => list_indexes(&mut tx, &body).await?,
            "DeleteIndex" => delete_index(&mut tx, &body).await?,
            "PutVectors" => put(&mut tx, &body).await?,
            "GetVectors" => get(&mut tx, &body).await?,
            "ListVectors" => list(&mut tx, &body).await?,
            "QueryVectors" => nearest(&mut tx, &body).await?,
            "DeleteVectors" => delete(&mut tx, &body).await?,
            _ => return Err(StorageError::no_route(&parts.method, &format!("/vector/{action}"))),
        };
        tx.commit().await?;
        Ok(answer
            .map_or_else(|| StatusCode::OK.into_response(), |it| axum::Json(it).into_response()))
    }

    /// Whoever signed a request, whose body is part of what is signed.
    fn signer_of(&self, parts: &Parts, body: &[u8]) -> Result<Caller, StorageError> {
        let hash = hex(&Sha256::digest(body));
        let (caller, claim, _) = self.signer(parts, &[], SERVICE, Some(&hash))?;
        if claim.payload == hash { Ok(caller) } else { Err(signature::mismatch()) }
    }
}

fn allowed(caller: &Caller) -> Result<(), StorageError> {
    let may = caller.role == "service_role";
    if may { Ok(()) } else { Err(StorageError::denied("Access denied: Invalid role")) }
}

fn must(path: &str, what: &str) -> StorageError {
    StorageError::invalid(format!("body{path} must {what}"))
}

fn parameter(message: impl Into<String>) -> StorageError {
    StorageError { message: message.into(), ..StorageError::invalid_parameter("") }
}

fn no(name: &str) -> StorageError {
    StorageError::s3(404, "NotFoundException", format!("resource \"{name}\" not found"))
}

/// What PostgreSQL says of a request about vectors.
fn said(error: sqlx::Error, body: &Value) -> StorageError {
    let database = error.as_database_error();
    let code = database.and_then(|error| error.code()).unwrap_or_default();
    match database {
        // As of vectors of another size, or with numbers that are too large, and of keys an index cannot hold.
        Some(error) if code.starts_with("22") || code == "54000" => parameter(error.message()),
        // Somebody deleted it a moment ago.
        Some(_) if code == "42P01" => no(body["indexName"].as_str().unwrap_or_default()),
        _ => error.into(),
    }
}

fn needed<'a>(body: &'a Value, field: &str) -> Result<&'a str, StorageError> {
    text(body, field)?.ok_or_else(|| must("", &format!("have required property '{field}'")))
}

fn up_to(body: &Value, field: &str, least: i64, most: i64) -> Result<Option<i64>, StorageError> {
    match number(body, field, least)? {
        Some(number) if number > most => Err(must(&format!("/{field}"), &format!("be <= {most}"))),
        number => Ok(number),
    }
}

/// Several names a page.
struct Page<'a> {
    prefix: &'a str,
    after: Option<&'a str>,
    size: i64,
}

impl<'a> Page<'a> {
    fn of(body: &'a Value) -> Result<Self, StorageError> {
        Ok(Self {
            prefix: text(body, "prefix")?.unwrap_or_default(),
            after: text(body, "nextToken")?,
            size: up_to(body, "maxResults", 1, MAX_LIST)?.unwrap_or(MAX_LIST),
        })
    }
}

/// A page of a list that was asked for one more, as `field`, and where the next begins.
fn page(field: &str, mut all: Vec<Value>, size: i64, named: &str) -> Value {
    let more = all.len() as i64 > size;
    all.truncate(size as usize);
    let next = all.last().filter(|_| more).map(|last| last[named].clone());
    let mut page = listed(field, all);
    if let Some(next) = next {
        page["nextToken"] = next;
    }
    page
}

/// Without a copy of what may be large.
fn listed(field: &str, all: Vec<Value>) -> Value {
    Map::from_iter([(field.to_owned(), all.into())]).into()
}

type Answer = Result<Option<Value>, StorageError>;

async fn create_bucket(tx: &mut Tx, body: &Value) -> Answer {
    let name = needed(body, "vectorBucketName")?;
    let created = "insert into storage.buckets_vectors (id) values ($1) on conflict do nothing";
    let created = sqlx::query(created).bind(name).execute(&mut **tx).await?;
    if created.rows_affected() == 0 {
        let message = format!("vector bucket \"{name}\" already exists");
        return Err(StorageError::s3(409, "ConflictException", message));
    }
    Ok(None)
}

const SECONDS: &str = "floor(extract(epoch from created_at))::bigint";

async fn get_bucket(tx: &mut Tx, body: &Value) -> Answer {
    let name = needed(body, "vectorBucketName")?;
    let found = format!("select {SECONDS} from storage.buckets_vectors where id = $1");
    let found = sqlx::query_scalar::<_, i64>(AssertSqlSafe(found)).bind(name);
    let created = found.fetch_optional(&mut **tx).await?.ok_or_else(|| no(name))?;
    Ok(Some(json!({ "vectorBucket": { "vectorBucketName": name, "creationTime": created } })))
}

async fn list_buckets(tx: &mut Tx, body: &Value) -> Answer {
    let asked = Page::of(body)?;
    let found = format!(
        "select json_build_object('vectorBucketName', id, 'creationTime', {SECONDS})
         from storage.buckets_vectors
         where starts_with(id, $1) and ($2::text is null or id > $2) order by id limit $3"
    );
    let found = sqlx::query_scalar(AssertSqlSafe(found)).bind(asked.prefix).bind(asked.after);
    let found = found.bind(asked.size + 1).fetch_all(&mut **tx).await?;
    Ok(Some(page("vectorBuckets", found, asked.size, "vectorBucketName")))
}

async fn delete_bucket(tx: &mut Tx, body: &Value) -> Answer {
    let name = needed(body, "vectorBucketName")?;
    let deleted = sqlx::query("delete from storage.buckets_vectors where id = $1").bind(name);
    deleted.execute(&mut **tx).await.map_err(|error| {
        let code = error.as_database_error().and_then(|error| error.code());
        if code.as_deref() == Some("23503") {
            let message = format!("Vector Bucket \"{name}\" not empty");
            return StorageError::s3(400, "VectorBucketNotEmpty", message);
        }
        error.into()
    })?;
    Ok(None)
}

fn is_index_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    (3..=45).contains(&name.len())
        && name.chars().all(|c| plain(c) || c == '.' || c == '-')
        && name.starts_with(plain)
        && name.ends_with(plain)
}

fn one_of<'a>(body: &'a Value, field: &str, all: &[&str]) -> Result<&'a str, StorageError> {
    let value = needed(body, field)?;
    let known = all.contains(&value).then_some(value);
    known.ok_or_else(|| must(&format!("/{field}"), "be equal to one of the allowed values"))
}

async fn create_index(tx: &mut Tx, body: &Value) -> Answer {
    let kind = one_of(body, "dataType", &["float32"])?;
    let dimension = up_to(body, "dimension", 1, 4096)?
        .ok_or_else(|| must("", "have required property 'dimension'"))?;
    let metric = one_of(body, "distanceMetric", &["cosine", "euclidean"])?;
    let (bucket, name) = (needed(body, "vectorBucketName")?, needed(body, "indexName")?);
    if !is_index_name(name) {
        let pattern = "match pattern \"^[a-z0-9](?:[a-z0-9.-]{1,61})?[a-z0-9]$\"";
        return Err(must("/indexName", &format!("have 3 to 45 characters and {pattern}")));
    }
    let settings = &body["metadataConfiguration"];
    if !settings.is_null() {
        let hidden = texts(settings, "nonFilterableMetadataKeys")?;
        let different: HashSet<_> = hidden.iter().collect();
        let short = hidden.iter().all(|key| (1..=63).contains(&key.encode_utf16().count()));
        if !(1..=10).contains(&hidden.len()) || different.len() < hidden.len() || !short {
            let path = "/metadataConfiguration/nonFilterableMetadataKeys";
            return Err(must(path, "be 1 to 10 different names of 1 to 63 characters"));
        }
    }
    if dimension > MAX_DIMENSION {
        return Err(parameter(format!(
            "dimension must be an integer in [1, {MAX_DIMENSION}] for this vector backend, got: {dimension}"
        )));
    }
    let settings = (!settings.is_null())
        .then(|| json!({ "nonFilterableMetadataKeys": settings["nonFilterableMetadataKeys"] }));
    let created = sqlx::query_scalar::<_, String>(
        "insert into storage.vector_indexes
           (bucket_id, name, data_type, dimension, distance_metric, metadata_configuration)
         select id, $2, $3, $4, $5, $6 from storage.buckets_vectors where id = $1 for key share
         on conflict do nothing returning id",
    );
    let created = created.bind(bucket).bind(name).bind(kind).bind(dimension as i32).bind(metric);
    if created.bind(settings.map(Json)).fetch_optional(&mut **tx).await?.is_none() {
        get_bucket(tx, body).await?;
        let message = format!("vector index \"{name}\" already exists");
        return Err(StorageError::s3(409, "ConflictException", message));
    }
    let there: bool =
        sqlx::query_scalar("select storage_vectors.prepare()").fetch_one(&mut **tx).await?;
    if !there {
        return Err(StorageError::unsupported("A vector index without pgvector 0.7 or later"));
    }
    let index = find(tx, body).await?;
    let table = &index.table;
    let class = if index.is_euclidean() { "halfvec_l2_ops" } else { "halfvec_cosine_ops" };
    let table = format!(
        "create table {table} (
           key text primary key, embedding halfvec({dimension}) not null, metadata jsonb not null
         );
         create index on {table} using hnsw (embedding {class})"
    );
    sqlx::raw_sql(AssertSqlSafe(table)).execute(&mut **tx).await?;
    Ok(None)
}

/// The index a request names, whose operators and types are in reach from here on.
async fn find(tx: &mut Tx, body: &Value) -> Result<Index, StorageError> {
    let (bucket, name) = (needed(body, "vectorBucketName")?, needed(body, "indexName")?);
    let found = sqlx::query(
        "select format('storage_vectors.%I', 'vector_' || it.id), distance_metric,
           coalesce(metadata_configuration -> 'nonFilterableMetadataKeys', '[]'),
           set_config('search_path', coalesce(quote_ident(nspname), ''), true)
         from storage.vector_indexes it
         left join (pg_extension join pg_namespace there on there.oid = extnamespace) on extname = 'vector'
         where bucket_id = $1 and name = $2",
    );
    let found = found.bind(bucket).bind(name).fetch_optional(&mut **tx).await?;
    let found = found.ok_or_else(|| no(name))?;
    let Json(hidden) = found.try_get(2)?;
    Ok(Index { table: found.try_get(0)?, metric: found.try_get(1)?, hidden })
}

impl Index {
    fn is_euclidean(&self) -> bool {
        self.metric == "euclidean"
    }
}

async fn get_index(tx: &mut Tx, body: &Value) -> Answer {
    let (bucket, name) = (needed(body, "vectorBucketName")?, needed(body, "indexName")?);
    let found = format!(
        "select json_strip_nulls(json_build_object('indexName', name, 'dataType', data_type, 'dimension', dimension,
           'distanceMetric', distance_metric, 'metadataConfiguration', metadata_configuration,
           'vectorBucketName', bucket_id, 'creationTime', {SECONDS}))
         from storage.vector_indexes where bucket_id = $1 and name = $2"
    );
    let found = sqlx::query_scalar::<_, Value>(AssertSqlSafe(found)).bind(bucket).bind(name);
    let found = found.fetch_optional(&mut **tx).await?.ok_or_else(|| no(name))?;
    Ok(Some(json!({ "index": found })))
}

async fn list_indexes(tx: &mut Tx, body: &Value) -> Answer {
    let (bucket, asked) = (needed(body, "vectorBucketName")?, Page::of(body)?);
    let found = format!(
        "select json_build_object('indexName', name, 'vectorBucketName', bucket_id, 'creationTime', {SECONDS})
         from storage.vector_indexes
         where bucket_id = $1 and starts_with(name, $2) and ($3::text is null or name > $3)
         order by name limit $4"
    );
    let found = sqlx::query_scalar(AssertSqlSafe(found)).bind(bucket).bind(asked.prefix);
    let found = found.bind(asked.after).bind(asked.size + 1).fetch_all(&mut **tx).await?;
    Ok(Some(page("indexes", found, asked.size, "indexName")))
}

async fn delete_index(tx: &mut Tx, body: &Value) -> Answer {
    let index = find(tx, body).await?;
    let deleted = "delete from storage.vector_indexes where bucket_id = $1 and name = $2";
    let deleted = sqlx::query(deleted).bind(body["vectorBucketName"].as_str());
    deleted.bind(body["indexName"].as_str()).execute(&mut **tx).await?;
    let dropped = format!("drop table if exists {}", index.table);
    sqlx::raw_sql(AssertSqlSafe(dropped)).execute(&mut **tx).await?;
    Ok(None)
}

fn is_plain(value: &Value) -> bool {
    value.is_string() || value.is_boolean() || value.is_number()
}

fn check_key(key: &str, path: &str) -> Result<(), StorageError> {
    let fits = (1..=MAX_KEY).contains(&key.encode_utf16().count());
    if fits { Ok(()) } else { Err(must(path, &format!("have 1 to {MAX_KEY} characters"))) }
}

fn keys(body: &Value, most: usize) -> Result<Vec<&str>, StorageError> {
    let keys = texts(body, "keys")?;
    if !(1..=most).contains(&keys.len()) {
        return Err(must("/keys", &format!("have 1 to {most} items")));
    }
    keys.iter().try_for_each(|key| check_key(key, "/keys"))?;
    Ok(keys)
}

/// Text, as pgvector reads it.
fn embedding(value: &Value, path: &str) -> Result<String, StorageError> {
    let numbers = value["float32"].as_array().filter(|all| !all.is_empty());
    let numbers = numbers.filter(|all| all.iter().all(Value::is_number));
    let numbers =
        numbers.ok_or_else(|| must(&format!("{path}/float32"), "be a list of numbers"))?;
    Ok(Value::from(numbers.as_slice()).to_string())
}

fn check_metadata(
    key: &str,
    metadata: &Map<String, Value>,
    hidden: &[String],
) -> Result<(), StorageError> {
    let limit = |what: &str| Err(parameter(format!("Invalid record for key '{key}': {what}")));
    if metadata.len() > MAX_FIELDS {
        return limit(&format!("Metadata must have at most {MAX_FIELDS} keys"));
    }
    if json!(metadata).to_string().len() > MAX_METADATA {
        return limit(&format!("Total metadata must have at most {MAX_METADATA} bytes"));
    }
    let searched: Map<_, _> =
        metadata.clone().into_iter().filter(|(name, _)| !hidden.contains(name)).collect();
    if json!(searched).to_string().len() > MAX_FILTERABLE {
        return limit(&format!("Filterable metadata must have at most {MAX_FILTERABLE} bytes"));
    }
    Ok(())
}

async fn put(tx: &mut Tx, body: &Value) -> Answer {
    let vectors = body["vectors"].as_array().filter(|all| (1..=MAX_PUT).contains(&all.len()));
    let vectors = vectors.ok_or_else(|| must("/vectors", &format!("have 1 to {MAX_PUT} items")))?;
    let index = find(tx, body).await?;
    let mut seen = HashSet::new();
    let mut columns = [vec![], vec![], vec![]];
    for (at, vector) in vectors.iter().enumerate() {
        let path = format!("/vectors/{at}");
        let key = vector["key"].as_str();
        let key = key.ok_or_else(|| must(&path, "have required property 'key'"))?;
        check_key(key, &format!("{path}/key"))?;
        if !seen.insert(key) {
            return Err(parameter("Request must not contain duplicate keys"));
        }
        let given = embedding(&vector["data"], &format!("{path}/data"))?;
        let nothing = Map::new();
        let metadata = match vector.get("metadata") {
            None => &nothing,
            Some(metadata) => metadata
                .as_object()
                .ok_or_else(|| must(&format!("{path}/metadata"), "be object"))?,
        };
        let fits = |value: &Value| {
            is_plain(value) || value.as_array().is_some_and(|all| all.iter().all(is_plain))
        };
        if let Some((field, _)) = metadata.iter().find(|(_, value)| !fits(value)) {
            let what = "be text, a number, true or false, or a list of them";
            return Err(must(&format!("{path}/metadata/{field}"), what));
        }
        check_metadata(key, metadata, &index.hidden)?;
        for (column, value) in
            columns.iter_mut().zip([key.to_owned(), given, json!(metadata).to_string()])
        {
            column.push(value);
        }
    }
    // In order, so that two that change the same do not wait for each other.
    let kept = format!(
        "insert into {} (key, embedding, metadata)
         select key, embedding::halfvec, metadata::jsonb
         from unnest($1::text[], $2::text[], $3::text[]) as given (key, embedding, metadata) order by key
         on conflict (key) do update set embedding = excluded.embedding, metadata = excluded.metadata",
        index.table
    );
    // Each is put in its place in a graph, which takes longer than a client's statement may.
    let patience = "select set_config('statement_timeout', '60s', true)";
    sqlx::query(patience).execute(&mut **tx).await?;
    let [keys, embeddings, metadata] = columns;
    let kept = sqlx::query(AssertSqlSafe(kept)).bind(keys).bind(embeddings).bind(metadata);
    kept.execute(&mut **tx).await.map_err(|error| said(error, body))?;
    Ok(Some(json!({})))
}

async fn get(tx: &mut Tx, body: &Value) -> Answer {
    let (keys, index) = (keys(body, MAX_GET)?, find(tx, body).await?);
    let found =
        format!("select {} from {} where key = any($1)", Shown::of(body)?.columns(), index.table);
    let found = sqlx::query(AssertSqlSafe(found)).bind(keys).fetch_all(&mut **tx).await;
    Ok(Some(listed("vectors", shown(found, body)?)))
}

async fn delete(tx: &mut Tx, body: &Value) -> Answer {
    let (keys, index) = (keys(body, MAX_PUT)?, find(tx, body).await?);
    let deleted = format!("delete from {} where key = any($1)", index.table);
    let deleted = sqlx::query(AssertSqlSafe(deleted)).bind(keys).execute(&mut **tx).await;
    deleted.map_err(|error| said(error, body))?;
    Ok(None)
}

/// What an answer has of each vector.
struct Shown {
    data: bool,
    metadata: bool,
}

impl Shown {
    fn of(body: &Value) -> Result<Self, StorageError> {
        let is = |field| Ok::<_, StorageError>(switch(body, field)?.unwrap_or_default());
        Ok(Self { data: is("returnData")?, metadata: is("returnMetadata")? })
    }

    fn columns(&self) -> String {
        let data = ["", ", embedding::text::json as data"][usize::from(self.data)];
        ["key", data, ["", ", metadata"][usize::from(self.metadata)]].concat()
    }
}

fn shown(found: Result<Vec<PgRow>, sqlx::Error>, body: &Value) -> Result<Vec<Value>, StorageError> {
    let found = found.map_err(|error| said(error, body))?;
    let shown = found.iter().map(|row| {
        let mut one = json!({ "key": row.get::<&str, _>("key") });
        // A distance that is no number, as from nowhere, is null.
        if let Ok(distance) = row.try_get::<f64, _>("distance") {
            one["distance"] = json!(distance);
        }
        if let Ok(data) = row.try_get::<Value, _>("data") {
            one["data"] = json!({ "float32": data });
        }
        if let Ok(metadata) = row.try_get::<Value, _>("metadata") {
            one["metadata"] = metadata;
        }
        one
    });
    Ok(shown.collect())
}

async fn list(tx: &mut Tx, body: &Value) -> Answer {
    let size = up_to(body, "maxResults", 1, MAX_VECTORS)?.unwrap_or(MAX_LIST);
    let after = text(body, "nextToken")?;
    let of = up_to(body, "segmentCount", 1, MAX_SEGMENTS)?;
    let segment = up_to(body, "segmentIndex", 0, MAX_SEGMENTS - 1)?;
    if of.is_some() != segment.is_some() {
        return Err(parameter("segmentCount and segmentIndex must be provided together"));
    }
    if of.is_some_and(|of| segment >= Some(of)) {
        return Err(parameter("segmentIndex must be less than segmentCount"));
    }
    let index = find(tx, body).await?;
    let found = format!(
        "select {} from {} where ($1::text is null or key > $1)
           and ($2::bigint is null or mod(abs(hashtext(key)::bigint), $2) = $3)
         order by key limit $4",
        Shown::of(body)?.columns(),
        index.table
    );
    let found = sqlx::query(AssertSqlSafe(found)).bind(after).bind(of).bind(segment);
    let found = shown(found.bind(size + 1).fetch_all(&mut **tx).await, body)?;
    Ok(Some(page("vectors", found, size, "key")))
}

const QUERY: [&str; 9] = [
    "filter",
    "indexArn",
    "indexName",
    "nextToken",
    "queryVector",
    "returnDistance",
    "returnMetadata",
    "topK",
    "vectorBucketName",
];

fn only(value: &Value, path: &str, known: &[&str]) -> Result<(), StorageError> {
    let mut fields = value.as_object().into_iter().flat_map(Map::keys);
    match fields.find(|field| !known.contains(&field.as_str())) {
        Some(_) => Err(must(path, "NOT have additional properties")),
        None => Ok(()),
    }
}

async fn nearest(tx: &mut Tx, body: &Value) -> Answer {
    // Misspelt, a filter would find what it is there to leave out.
    only(body, "", &QUERY)?;
    only(&body["queryVector"], "/queryVector", &["float32"])?;
    let to = embedding(&body["queryVector"], "/queryVector")?;
    let most = up_to(body, "topK", 1, 10_000)?;
    let most = most.ok_or_else(|| must("", "have required property 'topK'"))?;
    if most > MAX_NEAREST {
        return Err(parameter(format!(
            "topK must be an integer in [1, {MAX_NEAREST}], got: {most}"
        )));
    }
    if text(body, "nextToken")?.is_some() {
        return Err(parameter("QueryVectors pagination is not supported by the pgvector backend"));
    }
    let shows = Shown { data: false, ..Shown::of(body)? };
    let index = find(tx, body).await?;
    let away = if index.is_euclidean() { "embedding <-> " } else { "embedding <=> " };

    let mut query = QueryBuilder::new(["select ", &shows.columns()].concat());
    if switch(body, "returnDistance")?.unwrap_or_default() {
        query.push([", ", away].concat()).push_bind(&to).push("::halfvec as distance");
    }
    query.push(" from ").push(&index.table);
    if let Some(filter) = body.get("filter") {
        query.push(" where ");
        filter::push(&mut query, filter, &index.hidden)?;
    }
    query
        .push([" order by ", away].concat())
        .push_bind(&to)
        .push("::halfvec limit ")
        .push_bind(most);

    // Of an index's candidates a filter may leave too few. Then it is to look on, which pgvector can as of 0.8.
    sqlx::query(
        "select set_config('hnsw.ef_search', $1, true),
           case when string_to_array(extversion, '.')::int[] >= '{0,8}'
             then set_config('hnsw.iterative_scan', 'strict_order', true) end
         from pg_extension where extname = 'vector'",
    )
    .bind(most.max(40).to_string())
    .execute(&mut **tx)
    .await?;
    let found = query.build().fetch_all(&mut **tx).await;
    let mut answer = listed("vectors", shown(found, body)?);
    answer["distanceMetric"] = index.metric.into();
    Ok(Some(answer))
}
