//! A bucket's objects page by page, with folders made up from their names; for `/object/list-v2` and S3.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::error::StorageError;
use super::{Body, Shared, Storage, json_body, text};
use crate::db::Caller;

/// The most a page holds.
pub const PAGE: usize = 1000;

/// An object, or without an id a folder.
#[derive(Clone, Default, sqlx::FromRow, Serialize)]
pub struct Entry {
    pub name: String,
    pub id: Option<Uuid>,
    pub version: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    pub created_at: Option<DateTime<Utc>>,
    pub last_accessed_at: Option<DateTime<Utc>>,
    pub metadata: Option<Value>,
    /// Since when another is current.
    archived_at: Option<DateTime<Utc>>,
    is_delete_marker: Option<bool>,
    is_versioned: Option<bool>,
}

/// Whether to list a kind of row beside the usual ones, or alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Extra {
    #[default]
    Exclude,
    Include,
    Only,
}

/// Which rows of an object to list. Usually its current one, unless that says it was removed.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub struct Rows {
    noncurrent: Extra,
    markers: Extra,
}

impl Rows {
    /// What a request says of it. What it says nothing of is as in `known`, a page before; it may not say otherwise.
    pub fn asked(body: &Value, known: Option<Self>) -> Result<Self, StorageError> {
        let one = |field: &str, known: Option<Extra>| {
            let asked = match text(body, field)? {
                None => return Ok(known.unwrap_or_default()),
                Some("exclude") => Extra::Exclude,
                Some("include") => Extra::Include,
                Some("only") => Extra::Only,
                Some(_) => {
                    let what = "must be equal to one of the allowed values";
                    return Err(StorageError::invalid(format!("body/{field} {what}")));
                }
            };
            match known.filter(|known| *known != asked) {
                Some(known) => Err(another(field, &format!("{known:?}").to_lowercase())),
                None => Ok(asked),
            }
        };
        Ok(Self {
            noncurrent: one("noncurrentVersions", known.map(|known| known.noncurrent))?,
            markers: one("deleteMarkers", known.map(|known| known.markers))?,
        })
    }

    pub fn sql(self) -> String {
        let one = |extra, usual: &str, other: &str| match extra {
            Extra::Exclude => format!(" and {usual}"),
            Extra::Include => String::new(),
            Extra::Only => format!(" and {other}"),
        };
        one(self.noncurrent, "archived_at is null", "archived_at is not null")
            + &one(self.markers, "not is_delete_marker", "is_delete_marker")
    }

    /// Whether a name can be there more than once.
    fn many(self) -> bool {
        self.noncurrent != Extra::Exclude
    }
}

/// A page asked for with something else than the one before it.
fn another(field: &str, was: &str) -> StorageError {
    let message = format!(
        "{field} must match the value used to obtain this continuation token (expected \"{was}\")"
    );
    StorageError { message, ..StorageError::invalid_parameter(field) }
}

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub enum Column {
    #[default]
    Name,
    Created,
    Updated,
}

/// Where a page begins: after this entry, in this order.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Cursor {
    pub after: String,
    pub at: Option<DateTime<Utc>>,
    pub by: Column,
    pub descending: bool,
    /// Of the one object that has the prefix for its name.
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    pub rows: Rows,
    /// Of a name that is there more than once, which one.
    #[serde(default)]
    pub archived_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub version: Option<String>,
}

impl Cursor {
    pub fn read(text: &str) -> Result<Self, StorageError> {
        let bytes = URL_SAFE_NO_PAD.decode(text).ok();
        let cursor = bytes.and_then(|bytes| serde_json::from_slice(&bytes).ok());
        cursor.ok_or_else(|| StorageError::invalid_parameter("continuation token"))
    }

    pub fn written(&self) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).expect("plain fields"))
    }
}

#[derive(Default)]
pub struct Page {
    pub folders: Vec<Entry>,
    pub objects: Vec<Entry>,
    pub next: Option<Cursor>,
}

impl Storage {
    pub async fn page(
        &self,
        caller: &Caller,
        operation: &str,
        bucket: &str,
        (prefix, delimiter): (&str, &str),
        from: Cursor,
        limit: usize,
    ) -> Result<Page, StorageError> {
        if limit == 0 {
            return Ok(Page::default());
        }
        let rows = from.rows.sql();
        let objects = format!(
            "select name collate \"C\" as name, id, version, updated_at, created_at,
               last_accessed_at, metadata, archived_at, is_delete_marker, is_versioned
             from storage.objects
             where bucket_id = $1 and starts_with(name, $2) and name collate \"C\" >= $2 and $3 = ''{rows}"
        );
        // What comes before the first delimiter after the prefix is a folder.
        const FOLDED: &str = "select name collate \"C\" as name, id, version, updated_at, created_at,
               last_accessed_at, metadata, archived_at, is_delete_marker, is_versioned
             from found where cut = 0
             union all
             select left(name, length($2) + cut + length($3) - 1) collate \"C\", null, null, max(updated_at),
               max(created_at), max(last_accessed_at), null, null, null, null
             from found where cut > 0 group by 1";
        let (order, than) = if from.descending { ("desc", "<") } else { ("asc", ">") };
        let past = match (from.descending, from.rows.many()) {
            // Nothing comes before the empty name; said plainly, so that the index leads there.
            (false, false) => "name collate \"C\" > $4",
            (true, false) => "($6 or name collate \"C\" < $4)",
            // The rest of a name's versions, from the current one back.
            (false, true) => {
                "name collate \"C\" >= $4 and (name <> $4 or id is not null and \
                 (coalesce(archived_at, 'infinity'), coalesce(version, '')) < (coalesce($8, 'infinity'), $9))"
            }
            (true, true) => {
                "($6 or name collate \"C\" <= $4 and (name <> $4 or id is not null and \
                 (coalesce(archived_at, 'infinity'), coalesce(version, '')) < (coalesce($8, 'infinity'), $9)))"
            }
        };
        let column = match from.by {
            Column::Name => "null::timestamptz",
            Column::Created => "created_at",
            Column::Updated => "updated_at",
        };
        let after = match (from.by, delimiter) {
            (Column::Name, "") => past.to_owned(),
            // A folder whose rest is still to come counts, though its own name is past.
            (Column::Name, _) => {
                format!("({past} or id is null and name <> $4 and starts_with($4, name))")
            }
            _ => format!(
                "($6 or ({column}, name, coalesce(version, '')) {than} ($5, $4 collate \"C\", $9))"
            ),
        };
        let (first, source) = match delimiter {
            "" => (String::new(), &*objects),
            _ => {
                let past = if from.by == Column::Name { past } else { "true" };
                let found = format!(
                    "with found as (
                       select *, strpos(substr(name, length($2) + 1), $3) as cut from storage.objects
                       where bucket_id = $1 and starts_with(name, $2) and name collate \"C\" >= $2 and {past}{rows}) "
                );
                (found, FOLDED)
            }
        };
        let after = if from.exact { format!("{after} and name = $2") } else { after };
        let within = match from.by {
            Column::Name => "archived_at desc, version desc".to_owned(),
            _ => format!("version {order}"),
        };
        // Said of every value, as not every order has a use for it.
        let sql = format!(
            "{first} select * from ({source}) entries
             where {after} and num_nulls($4, $5::timestamptz, $6::bool, $8::timestamptz, $9::text) is not null
             order by {column} {order}, name {order}, {within} limit $7"
        );
        let mut tx = self.begin(caller, operation).await?;
        let mut entries: Vec<Entry> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(bucket)
            .bind(prefix)
            .bind(delimiter)
            .bind(&from.after)
            .bind(from.at)
            .bind(from.after.is_empty())
            .bind(limit as i64 + 1)
            .bind(from.archived_at)
            .bind(from.version.as_deref().unwrap_or_default())
            .fetch_all(&mut *tx)
            .await?;
        let more = entries.len() > limit;
        entries.truncate(limit);
        let next = entries.last().filter(|_| more).map(|last| Cursor {
            after: last.name.clone(),
            at: match from.by {
                Column::Name => None,
                Column::Created => last.created_at,
                Column::Updated => last.updated_at,
            },
            archived_at: last.archived_at,
            version: last.version.clone(),
            ..from
        });
        let (folders, objects) = entries.into_iter().partition(|entry| entry.id.is_none());
        Ok(Page { folders, objects, next })
    }
}

pub async fn list(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    let limit = super::number(&body, "limit", 1)?;
    let limit = limit.map_or(PAGE, |limit| limit.min(PAGE as i64) as usize);
    let one_of = |name| {
        StorageError::invalid(format!(
            "body/sortBy/{name} must be equal to one of the allowed values"
        ))
    };
    let exact = super::switch(&body, "exactMatch")?;
    let from = match text(&body, "cursor")? {
        Some(cursor) => {
            let cursor = Cursor::read(cursor)?;
            if exact.is_some_and(|exact| exact != cursor.exact) {
                return Err(another("exactMatch", &cursor.exact.to_string()));
            }
            Cursor { rows: Rows::asked(&body, Some(cursor.rows))?, ..cursor }
        }
        None => Cursor {
            by: match text(&body["sortBy"], "column")? {
                None | Some("name") => Column::Name,
                Some("created_at") => Column::Created,
                Some("updated_at") => Column::Updated,
                Some(_) => return Err(one_of("column")),
            },
            descending: match text(&body["sortBy"], "order")? {
                None | Some("asc") => false,
                Some("desc") => true,
                Some(_) => return Err(one_of("order")),
            },
            exact: exact == Some(true),
            rows: Rows::asked(&body, None)?,
            ..Cursor::default()
        },
    };
    let prefix = text(&body, "prefix")?.unwrap_or_default();
    let folded = super::switch(&body, "with_delimiter")? == Some(true) && !from.exact;
    let delimiter = if folded { "/" } else { "" };
    let by_name = from.by == Column::Name;
    let operation = "storage.object.list_v2";
    let page = storage.page(&caller, operation, &bucket, (prefix, delimiter), from, limit).await?;
    let folder = |entry: &Entry| {
        // Of several objects only the order has a time to say.
        let time = |time: Option<DateTime<Utc>>| time.filter(|_| !by_name);
        json!({
            "name": entry.name, "bucket_id": bucket, "id": null, "last_accessed_at": null,
            "updated_at": time(entry.updated_at), "created_at": time(entry.created_at),
        })
    };
    let object = |entry: &Entry| {
        let mut said = json!(entry);
        if !delimiter.is_empty() {
            // The name in its folder.
            said["key"] = entry.name.rsplit('/').next().into();
        }
        said
    };
    let mut answer = json!({
        "folders": page.folders.iter().map(folder).collect::<Vec<_>>(),
        "objects": page.objects.iter().map(object).collect::<Vec<_>>(),
        "hasNext": page.next.is_some(),
    });
    if let Some(next) = page.next {
        answer["nextCursor"] = next.written().into();
        answer["nextCursorKey"] = next.after.into();
    }
    Ok(Json(answer).into_response())
}
