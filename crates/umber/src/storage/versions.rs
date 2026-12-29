//! The rows of an object. One is current. A bucket that keeps versions puts what is replaced or removed behind it, and
//! of what is removed a row says so, a delete marker.
//!
//! Policies know of one row. So what a caller may do is tried on that and taken back, and the service, which no policy
//! stops, moves the versions about.

use std::collections::HashSet;

use serde_json::Value;
use sqlx::{Acquire, Postgres, Transaction};
use uuid::Uuid;

use super::error::StorageError;
use super::files::check_name;
use super::objects::{Target, is_among};
use crate::db::{Caller, become_caller};

/// How many names one request may remove.
pub const AT_ONCE: usize = 1000;

type Tx = Transaction<'static, Postgres>;
/// A bucket, and a name in it.
pub type Place<'a> = (&'a str, &'a str);

#[derive(Clone, Copy, Debug, PartialEq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "UPPERCASE")]
pub enum Versioning {
    Disabled,
    Enabled,
    /// What was kept stays. What is written now takes turns in one row, as if none were.
    Suspended,
}

/// What an object is to hold.
#[derive(Clone, Copy)]
pub struct Contents<'a> {
    pub version: &'a str,
    pub metadata: &'a Value,
    pub user_metadata: Option<&'a Value>,
}

/// What there is of an object before it is written.
#[derive(sqlx::FromRow)]
pub struct Standing {
    pub versioning: Versioning,
    /// The row that is no version of its own, and what it holds.
    id: Option<Uuid>,
    version: Option<String>,
    /// Whether the current row says that it was removed.
    removed: bool,
    /// Of the current row, unless it says that.
    etag: Option<String>,
}

/// What is to go: whatever `names` are now, and versions of names.
#[derive(Default)]
pub struct Doomed<'a> {
    pub names: Vec<&'a str>,
    pub versions: Vec<(&'a str, &'a str)>,
}

/// What went, and the files that are of no more use, by name and version.
#[derive(Default)]
pub struct Gone {
    pub rows: Vec<Value>,
    pub files: Vec<(String, String)>,
}

/// A row `it` as clients get it.
pub const ROW: &str = "to_jsonb(it) - 'path_tokens' || jsonb_build_object(
    'owner', coalesce(it.owner_id, ''), 'owner_id', coalesce(it.owner_id, ''))";

/// One writer at a time per object, so the version a writer replaces is the one it removes.
pub async fn lock(tx: &mut Tx, places: &[Place<'_>]) -> Result<(), sqlx::Error> {
    // In one order everywhere, so two writers cannot wait for each other.
    let mut places = places.to_vec();
    places.sort();
    let (buckets, names): (Vec<_>, Vec<_>) = places.into_iter().unzip();
    sqlx::query(
        "select pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(bucket || '/' || name, 0))
         from unnest($1::text[], $2::text[]) place (bucket, name)",
    )
    .bind(buckets)
    .bind(names)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Until the transaction ends the bucket keeps to it.
pub async fn versioning(tx: &mut Tx, bucket: &str) -> Result<Versioning, sqlx::Error> {
    let kept = "select versioning_status from storage.buckets where id = $1 for share";
    let kept = sqlx::query_scalar(kept).bind(bucket).fetch_optional(&mut **tx).await?;
    Ok(kept.unwrap_or(Versioning::Disabled))
}

impl Standing {
    pub async fn of(tx: &mut Tx, (bucket, name): Place<'_>) -> Result<Self, StorageError> {
        let standing = sqlx::query_as(
            "select versioning_status as versioning, own.id,
               case when not own.is_delete_marker then own.version end as version,
               coalesce(it.is_delete_marker, false) as removed,
               case when not it.is_delete_marker then coalesce(it.metadata ->> 'eTag', '') end as etag
             from storage.buckets bucket
             left join storage.objects own
               on own.bucket_id = bucket.id and own.name collate \"C\" = $2 and not own.is_versioned
             left join storage.objects it
               on it.bucket_id = bucket.id and it.name collate \"C\" = $2 and it.archived_at is null
             where bucket.id = $1 for share of bucket",
        );
        let standing = standing.bind(bucket).bind(name).fetch_optional(&mut **tx).await?;
        standing.ok_or_else(StorageError::no_bucket)
    }

    /// Fails if the caller may not write. Leaves the transaction to them.
    pub async fn try_to_write(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        target: &Target<'_>,
        contents: Contents<'_>,
    ) -> Result<(), StorageError> {
        become_caller(tx, target.caller).await?;
        let over = target.upsert || self.removed;
        // As a version, so that none but the current row is in its way.
        insert(tx, target, Uuid::new_v4(), contents, over, true).await?;
        self.check(target)
    }

    /// Whether it is what the target may replace. Asked once policies have let the caller through.
    fn check(&self, target: &Target<'_>) -> Result<(), StorageError> {
        match (target.over, &self.etag) {
            (Some(_), None) => Err(StorageError::no_object()),
            (Some(seen), Some(etag)) if !is_among(etag, seen) => Err(StorageError::precondition()),
            _ => Ok(()),
        }
    }

    /// Writes what the target is to hold, if the caller may. Says which row has it, and which version is of no more use.
    pub async fn write(
        self,
        tx: &mut Tx,
        target: &Target<'_>,
        contents: Contents<'_>,
    ) -> Result<(Uuid, Option<String>), StorageError> {
        if self.versioning == Versioning::Disabled {
            let id = self.id.unwrap_or_else(Uuid::new_v4);
            become_caller(tx, target.caller).await?;
            insert(tx, target, id, contents, target.upsert, false).await?;
            self.check(target)?;
            return Ok((id, self.version));
        }
        let mut attempt = tx.begin().await?;
        self.try_to_write(&mut attempt, target, contents).await?;
        attempt.rollback().await?;
        self.put(tx, target.bucket, target.name, target.owner, contents).await
    }

    /// Makes the contents current, whoever may.
    pub async fn put(
        self,
        tx: &mut Tx,
        bucket: &str,
        name: &str,
        owner: Option<&str>,
        contents: Contents<'_>,
    ) -> Result<(Uuid, Option<String>), StorageError> {
        let rows = replace(tx, self.versioning, bucket, owner, &[name], Some(contents)).await?;
        let version = self.version.filter(|_| self.versioning != Versioning::Enabled);
        Ok((rows[0].0, version))
    }
}

/// Makes a new row current for each name: the contents', or without any a delete marker.
async fn replace(
    tx: &mut Tx,
    versioning: Versioning,
    bucket: &str,
    owner: Option<&str>,
    names: &[&str],
    contents: Option<Contents<'_>>,
) -> Result<Vec<(Uuid, Value)>, sqlx::Error> {
    let kept = versioning == Versioning::Enabled;
    // The time tells the order of versions: that at which this has the lock, not that at which it began.
    sqlx::query(
        "update storage.objects set archived_at = clock_timestamp(), updated_at = now()
         where bucket_id = $1 and name collate \"C\" = any($2) and archived_at is null and (is_versioned or $3)",
    )
    .bind(bucket)
    .bind(names)
    .bind(kept)
    .execute(&mut **tx)
    .await?;
    let sql = format!(
        "insert into storage.objects as it (bucket_id, name, owner, owner_id, version, metadata, user_metadata,
           is_delete_marker, is_versioned)
         select $1, name, $3, $4, coalesce($5, gen_random_uuid()::text), $6, $7, $5 is null, $8
         from unnest($2::text[]) name
         on conflict (bucket_id, name collate \"C\") where not is_versioned do update set
           owner = excluded.owner, owner_id = excluded.owner_id, version = excluded.version,
           metadata = excluded.metadata, user_metadata = excluded.user_metadata,
           is_delete_marker = excluded.is_delete_marker, archived_at = null, updated_at = now()
         returning id, {ROW}"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(bucket)
        .bind(names)
        .bind(uuid(owner))
        .bind(owner)
        .bind(contents.map(|contents| contents.version))
        .bind(contents.map(|contents| contents.metadata))
        .bind(contents.and_then(|contents| contents.user_metadata))
        .bind(kept)
        .fetch_all(&mut **tx)
        .await
}

/// Removes what the caller may remove.
pub async fn remove(
    tx: &mut Tx,
    caller: &Caller,
    bucket: &str,
    doomed: &Doomed<'_>,
) -> Result<Gone, StorageError> {
    let mut places: Vec<_> = doomed.names.iter().map(|name| (bucket, *name)).collect();
    places.extend(doomed.versions.iter().map(|(name, _)| (bucket, *name)));
    lock(tx, &places).await?;
    let versioning = versioning(tx, bucket).await?;
    if versioning == Versioning::Disabled && doomed.versions.is_empty() {
        become_caller(tx, caller).await?;
        return Ok(Gone::of(delete(tx, bucket, &doomed.names, &[]).await?));
    }
    let mut attempt = tx.begin().await?;
    if versioning != Versioning::Disabled {
        // Policies are asked about a row. Of what is not there that is the marker it would have, but nobody's: whoever
        // may remove what is theirs could otherwise take any name that is free.
        sqlx::query(
            "insert into storage.objects (bucket_id, name, version, is_delete_marker, is_versioned)
             select $1, name, gen_random_uuid()::text, true, true from unnest($2::text[]) name
             on conflict (bucket_id, name collate \"C\") where archived_at is null do nothing",
        )
        .bind(bucket)
        .bind(doomed.names.iter().filter(|name| check_name(name).is_ok()).collect::<Vec<_>>())
        .execute(&mut *attempt)
        .await?;
    }
    become_caller(&mut attempt, caller).await?;
    let may = delete(&mut attempt, bucket, &doomed.names, &doomed.versions).await?;
    attempt.rollback().await?;
    let text = |row: &Value, field: &str| row[field].as_str().unwrap_or_default().to_owned();
    let current = may.iter().filter(|row| row["archived_at"].is_null());
    let current: HashSet<_> = current.map(|row| text(row, "name")).collect();
    let may: HashSet<_> = may.iter().map(|row| (text(row, "name"), text(row, "version"))).collect();
    let mut names = doomed.names.clone();
    names.retain(|name| current.contains(*name));
    let mut versions = doomed.versions.clone();
    versions.retain(|(name, version)| may.contains(&((*name).to_owned(), (*version).to_owned())));
    take(tx, versioning, bucket, caller.user_id(), (&names, &versions)).await
}

/// The same, whoever may.
pub async fn take(
    tx: &mut Tx,
    versioning: Versioning,
    bucket: &str,
    owner: Option<&str>,
    (names, versions): (&[&str], &[(&str, &str)]),
) -> Result<Gone, StorageError> {
    let mut gone = Gone::default();
    let mut names = names.to_vec();
    names.sort();
    names.dedup();
    if versioning != Versioning::Disabled {
        if versioning == Versioning::Suspended {
            let files = "select name, version from storage.objects
                where bucket_id = $1 and name collate \"C\" = any($2) and not is_versioned and not is_delete_marker
                  and version is not null";
            let files = sqlx::query_as(files).bind(bucket).bind(&names);
            gone.files = files.fetch_all(&mut **tx).await?;
        }
        let markers = replace(tx, versioning, bucket, owner, &names, None).await?;
        gone.rows = markers.into_iter().map(|(_, row)| row).collect();
        names.clear();
    }
    let deleted = Gone::of(delete(tx, bucket, &names, versions).await?);
    let current = deleted.rows.iter().filter(|row| row["archived_at"].is_null());
    let bared: Vec<_> = current.filter_map(|row| row["name"].as_str()).collect();
    if !versions.is_empty() && !bared.is_empty() {
        sqlx::query(
            "update storage.objects it set archived_at = null, updated_at = now()
             from unnest($2::text[]) bared (name), lateral (
               select id from storage.objects
               where bucket_id = $1 and name collate \"C\" = bared.name
               order by archived_at desc, created_at desc, version desc limit 1 for update
             ) latest where it.id = latest.id",
        )
        .bind(bucket)
        .bind(&bared)
        .execute(&mut **tx)
        .await?;
    }
    gone.rows.extend(deleted.rows);
    gone.files.extend(deleted.files);
    Ok(gone)
}

/// The current rows of `names`, and `versions`.
async fn delete(
    tx: &mut Transaction<'_, Postgres>,
    bucket: &str,
    names: &[&str],
    versions: &[(&str, &str)],
) -> Result<Vec<Value>, sqlx::Error> {
    let (of, versions): (Vec<_>, Vec<_>) = versions.iter().copied().unzip();
    let sql = format!(
        "delete from storage.objects it where bucket_id = $1 and name collate \"C\" = any($2::text[] || $3::text[])
           and (archived_at is null and name collate \"C\" = any($2)
             or (name collate \"C\", version) in (select * from unnest($3::text[], $4::text[])))
         returning {ROW}"
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(bucket)
        .bind(names)
        .bind(of)
        .bind(versions)
        .fetch_all(&mut **tx)
        .await
}

impl Gone {
    pub fn of(rows: Vec<Value>) -> Self {
        let kept = rows.iter().filter(|row| row["is_delete_marker"] != true);
        let files = kept.filter_map(|row| {
            Some((row["name"].as_str()?.to_owned(), row["version"].as_str()?.to_owned()))
        });
        Self { files: files.collect(), rows }
    }
}

/// Asks for nothing back: that would need a policy to read, and a bucket may be for dropping files into only.
async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    target: &Target<'_>,
    id: Uuid,
    contents: Contents<'_>,
    over: bool,
    is_versioned: bool,
) -> Result<(), sqlx::Error> {
    const INSERT: &str = "insert into storage.objects
        (id, bucket_id, name, owner, owner_id, version, metadata, user_metadata, is_versioned)
        values ($1, $2, $3, $4, $5, $6, $7, $8, $9)";
    const UPSERT: &str = "insert into storage.objects
        (id, bucket_id, name, owner, owner_id, version, metadata, user_metadata, is_versioned)
        values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        on conflict (bucket_id, name collate \"C\") where archived_at is null do update set
          owner = excluded.owner, owner_id = excluded.owner_id, version = excluded.version,
          metadata = excluded.metadata, user_metadata = excluded.user_metadata, updated_at = now()";
    sqlx::query(if over { UPSERT } else { INSERT })
        .bind(id)
        .bind(target.bucket)
        .bind(target.name)
        .bind(uuid(target.owner))
        .bind(target.owner)
        .bind(contents.version)
        .bind(contents.metadata)
        .bind(contents.user_metadata)
        .bind(is_versioned)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn uuid(owner: Option<&str>) -> Option<Uuid> {
    owner?.parse().ok()
}
