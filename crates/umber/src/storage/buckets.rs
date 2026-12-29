use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgExecutor;

use super::error::StorageError;
use super::files::check_bucket_name;
use super::versions::Gone;
use super::{Body, Shared, json_body, message};
use crate::db::Caller;

/// What a bucket demands of the objects in it.
#[derive(sqlx::FromRow)]
pub struct Rules {
    pub public: bool,
    pub file_size_limit: Option<i64>,
    pub allowed_mime_types: Option<Vec<String>>,
}

impl Rules {
    pub async fn of(bucket: &str, db: impl PgExecutor<'_>) -> Result<Self, StorageError> {
        sqlx::query_as(
            "select public, file_size_limit, allowed_mime_types from storage.buckets where id = $1",
        )
        .bind(bucket)
        .fetch_optional(db)
        .await?
        .ok_or_else(StorageError::no_bucket)
    }

    pub fn check_mime(&self, mime: &str) -> Result<(), StorageError> {
        let Some(allowed) = &self.allowed_mime_types else {
            return Ok(());
        };
        let essence = mime.split(';').next().unwrap_or_default().trim();
        let matches = |pattern: &String| match pattern.strip_suffix('*') {
            Some(prefix) => essence.starts_with(prefix),
            None => essence.eq_ignore_ascii_case(pattern),
        };
        if allowed.iter().any(matches) { Ok(()) } else { Err(StorageError::mime(essence)) }
    }

    pub fn size_limit(&self, server: u64) -> u64 {
        let own = self.file_size_limit.and_then(|limit| limit.try_into().ok());
        own.map_or(server, |own: u64| own.min(server))
    }
}

const FIELDS: &str = "json_build_object(
    'id', id, 'name', name, 'owner', coalesce(owner_id, ''), 'public', public, 'type', 'STANDARD',
    'versioning_status', versioning_status,
    'file_size_limit', file_size_limit, 'allowed_mime_types', allowed_mime_types,
    'created_at', created_at, 'updated_at', updated_at)";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Asked {
    limit: Option<String>,
    offset: Option<String>,
    sort_column: Option<String>,
    sort_order: Option<String>,
    #[serde(default)]
    search: String,
}

/// A whole number that is at least so much.
fn whole(name: &str, given: Option<&str>, least: i64) -> Result<Option<i64>, StorageError> {
    let refuse = |what| StorageError::invalid(format!("querystring/{name} must be {what}"));
    let Some(given) = given else { return Ok(None) };
    let given = given.parse().map_err(|_| refuse("integer".into()))?;
    if given < least { Err(refuse(format!(">= {least}"))) } else { Ok(Some(given)) }
}

/// One of `names`, or the first.
fn one_of<'a>(name: &str, given: Option<&str>, names: &[&'a str]) -> Result<&'a str, StorageError> {
    let Some(given) = given else { return Ok(names[0]) };
    names.iter().find(|each| **each == given).copied().ok_or_else(|| {
        let what = "must be equal to one of the allowed values";
        StorageError::invalid(format!("querystring/{name} {what}"))
    })
}

pub async fn list(
    State(storage): Shared,
    caller: Caller,
    asked: Result<Query<Asked>, QueryRejection>,
) -> Result<Response, StorageError> {
    let Query(asked) = asked.map_err(|error| StorageError::invalid(error.body_text()))?;
    let limit = whole("limit", asked.limit.as_deref(), 1)?;
    let offset = whole("offset", asked.offset.as_deref(), 0)?;
    let columns = ["name", "id", "created_at", "updated_at"];
    let column = one_of("sortColumn", asked.sort_column.as_deref(), &columns)?;
    let order = one_of("sortOrder", asked.sort_order.as_deref(), &["asc", "desc"])?;
    let mut tx = storage.begin(&caller, "storage.bucket.list").await?;
    let sql = format!(
        "select {FIELDS} from storage.buckets where strpos(lower(name), lower($1)) > 0
         order by {column} {order} limit $2 offset $3"
    );
    let buckets: Vec<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(asked.search)
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;
    Ok(Json(buckets).into_response())
}

pub async fn get(
    State(storage): Shared,
    Path(id): Path<String>,
    caller: Caller,
) -> Result<Response, StorageError> {
    let mut tx = storage.begin(&caller, "storage.bucket.get").await?;
    let sql = format!("select {FIELDS} from storage.buckets where id = $1");
    let bucket: Option<Value> =
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(&mut *tx).await?;
    let bucket = bucket.ok_or_else(StorageError::no_bucket)?;
    Ok(Json(bucket).into_response())
}

pub async fn create(
    State(storage): Shared,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let name = super::required(&body, "name")?;
    let id = super::text(&body, "id")?.unwrap_or(name);
    plain(&body)?;
    let versioning = versioning(&body, ["DISABLED", "ENABLED"])?;
    check_bucket_name(id)?;
    let mut tx = storage.begin(&caller, "storage.bucket.create").await?;
    sqlx::query(
        "insert into storage.buckets (id, name, owner_id, public, file_size_limit, allowed_mime_types,
           versioning_status)
         values ($1, $2, $3, $4, $5, $6, coalesce($7, 'DISABLED'))",
    )
    .bind(id)
    .bind(name)
    .bind(caller.user_id())
    .bind(super::switch(&body, "public")?.unwrap_or(false))
    .bind(size(&body["file_size_limit"])?)
    .bind(mime_types(&body)?)
    .bind(versioning)
    .execute(&mut *tx)
    .await
    .map_err(|e| match StorageError::from(e) {
        e if e.status == 409 => StorageError::duplicate("BucketAlreadyExists"),
        e => e,
    })?;
    tx.commit().await?;
    Ok(Json(json!({ "name": id })).into_response())
}

pub async fn update(
    State(storage): Shared,
    Path(id): Path<String>,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    plain(&body)?;
    let versioning = versioning(&body, ["ENABLED", "SUSPENDED"])?;
    let mut tx = storage.begin(&caller, "storage.bucket.update").await?;
    // A field left out keeps its value; one sent as null is cleared.
    let updated = sqlx::query(
        "update storage.buckets set
           public = coalesce($2, public),
           file_size_limit = case when $3 then $4 else file_size_limit end,
           allowed_mime_types = case when $5 then $6 else allowed_mime_types end,
           versioning_status = coalesce($7, versioning_status),
           updated_at = now()
         where id = $1",
    )
    .bind(id)
    .bind(super::switch(&body, "public")?)
    .bind(body.get("file_size_limit").is_some())
    .bind(size(&body["file_size_limit"])?)
    .bind(body.get("allowed_mime_types").is_some())
    .bind(mime_types(&body)?)
    .bind(versioning)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        let said = e.as_database_error().map(|e| e.message().to_owned());
        let said = said.filter(|said| said.starts_with("Cannot transition bucket versioning"));
        let refuse = |message| StorageError { message, ..StorageError::invalid_parameter("") };
        said.map_or_else(|| e.into(), refuse)
    })?;
    if updated.rows_affected() == 0 {
        return Err(StorageError::no_bucket());
    }
    tx.commit().await?;
    Ok(message("Successfully updated"))
}

pub async fn delete(
    State(storage): Shared,
    Path(id): Path<String>,
    caller: Caller,
) -> Result<Response, StorageError> {
    let mut tx = storage.begin(&caller, "storage.bucket.delete").await?;
    let deleted = sqlx::query("delete from storage.buckets where id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| match e.as_database_error() {
            Some(database) if database.is_foreign_key_violation() => StorageError::not_empty(),
            _ => e.into(),
        })?;
    if deleted.rows_affected() == 0 {
        return Err(StorageError::no_bucket());
    }
    tx.commit().await?;
    Ok(message("Successfully deleted"))
}

pub async fn empty(
    State(storage): Shared,
    Path(id): Path<String>,
    caller: Caller,
) -> Result<Response, StorageError> {
    let mut tx = storage.begin(&caller, "storage.bucket.empty").await?;
    Rules::of(&id, &mut *tx).await?;
    let gone = sqlx::query_scalar(
        "delete from storage.objects where bucket_id = $1
         returning jsonb_build_object('name', name, 'version', version, 'is_delete_marker', is_delete_marker)",
    );
    let gone = Gone::of(gone.bind(&id).fetch_all(&mut *tx).await?);
    tx.commit().await?;
    storage.clear(&id, gone).await;
    Ok(message("Successfully emptied"))
}

/// That a bucket is asked for of the one kind there is.
fn plain(body: &Value) -> Result<(), StorageError> {
    if body.get("lifecycle_configuration").is_some() {
        // It has a route of its own.
        return Err(StorageError::invalid("body must NOT be valid"));
    }
    match super::text(body, "type")? {
        None | Some("STANDARD") => Ok(()),
        Some(_) => Err(StorageError::unsupported("A bucket of another type than STANDARD")),
    }
}

/// What a bucket is to do with versions, of what it may be asked just then.
fn versioning<'a>(body: &'a Value, all: [&str; 2]) -> Result<Option<&'a str>, StorageError> {
    let asked = super::text(body, "versioning_status")?;
    if asked.is_some_and(|asked| !all.contains(&asked)) {
        let what = "must be equal to one of the allowed values";
        return Err(StorageError::invalid(format!("body/versioning_status {what}")));
    }
    Ok(asked)
}

fn mime_types(body: &Value) -> Result<Option<Vec<&str>>, StorageError> {
    let given = !body["allowed_mime_types"].is_null();
    given.then(|| super::texts(body, "allowed_mime_types")).transpose()
}

/// Bytes, as a number or as text such as `"5MB"`; units are decimal, as Supabase reads them.
fn size(value: &Value) -> Result<Option<i64>, StorageError> {
    if value.is_null() {
        return Ok(None);
    }
    let bytes = value.as_f64().or_else(|| {
        let text = value.as_str()?.to_ascii_uppercase();
        let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        let unit = match &text[digits.len()..] {
            "" | "B" => 1e0,
            "KB" => 1e3,
            "MB" => 1e6,
            "GB" => 1e9,
            _ => return None,
        };
        Some(digits.parse::<f64>().ok()? * unit)
    });
    match bytes {
        Some(bytes) if (0.0..1e15).contains(&bytes) => Ok(Some(bytes as i64)),
        _ => Err(StorageError::invalid(
            "body/file_size_limit must be a number of bytes, or text such as \"5MB\"",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_sizes_as_numbers_and_text() {
        for (value, bytes) in [
            (json!(null), None),
            (json!(100), Some(100)),
            (json!("100"), Some(100)),
            (json!("2KB"), Some(2000)),
            (json!("1.5mb"), Some(1_500_000)),
            (json!("1GB"), Some(1_000_000_000)),
        ] {
            assert_eq!(size(&value), Ok(bytes), "{value}");
        }
        for value in [json!(-1), json!("5TB"), json!("MB"), json!("5 MB"), json!({})] {
            assert!(size(&value).is_err(), "{value}");
        }
    }

    #[test]
    fn matches_mime_types_with_wildcards_and_parameters() {
        let rules = |types: Option<&[&str]>| Rules {
            public: false,
            file_size_limit: Some(10),
            allowed_mime_types: types.map(|t| t.iter().map(|t| t.to_string()).collect()),
        };
        assert!(rules(None).check_mime("any/thing").is_ok());
        assert!(rules(Some(&["text/plain"])).check_mime("text/plain; charset=utf-8").is_ok());
        assert!(rules(Some(&["image/*"])).check_mime("image/png").is_ok());
        assert!(rules(Some(&["image/*"])).check_mime("imagery/png").is_err());
        assert_eq!(rules(None).size_limit(100), 10);
        assert_eq!(rules(None).size_limit(5), 5);
    }
}
