//! How long a bucket keeps versions of its objects that are no longer current.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Days, Utc};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::Acquire;

use super::error::StorageError;
use super::versions::{self, Gone};
use super::{Body, Shared, Storage, json_body, message};
use crate::db::{Caller, become_caller};

const RULES: usize = 1000;
/// UTF-16 units, as S3 counts.
const ID: usize = 255;
const NEWER: u64 = 100;

/// What is wrong with a configuration, in the kinds S3 tells apart.
#[derive(Debug, PartialEq)]
pub enum Problem {
    Malformed(String),
    Argument(String),
    Request(String),
}

pub async fn get(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
) -> Result<Response, StorageError> {
    let operation = "storage.bucket.get_lifecycle";
    Ok(Json(storage.lifecycle(&caller, operation, &bucket).await?).into_response())
}

pub async fn put(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
    body: Body,
) -> Result<Response, StorageError> {
    let body = json_body(body)?;
    check(&body)?;
    let rules = read(&body).map_err(|problem| match problem {
        Problem::Malformed(text) | Problem::Argument(text) | Problem::Request(text) => {
            StorageError { message: text, ..StorageError::invalid_parameter("") }
        }
    })?;
    let operation = "storage.bucket.put_lifecycle";
    storage.set_lifecycle(&caller, operation, &bucket, Some(&rules)).await?;
    Ok(Json(rules).into_response())
}

pub async fn delete(
    State(storage): Shared,
    Path(bucket): Path<String>,
    caller: Caller,
) -> Result<Response, StorageError> {
    storage.set_lifecycle(&caller, "storage.bucket.delete_lifecycle", &bucket, None).await?;
    Ok(message("Successfully deleted"))
}

/// The types of a JSON body, in the words of Supabase's validator.
fn check(body: &Value) -> Result<(), StorageError> {
    let must = |path: &str, what: &str| StorageError::invalid(format!("body{path} must {what}"));
    let of = |value: &Value, path: &str, field: &str| {
        let value = value.get(field).cloned();
        value.ok_or_else(|| must(path, &format!("have required property '{field}'")))
    };
    let is =
        |right: bool, path: &str, what: &str| if right { Ok(()) } else { Err(must(path, what)) };
    let rules = of(body, "", "rules")?;
    let rules = rules.as_array().ok_or_else(|| must("/rules", "be array"))?;
    is(!rules.is_empty(), "/rules", "NOT have fewer than 1 items")?;
    is(rules.len() <= RULES, "/rules", &format!("NOT have more than {RULES} items"))?;
    for (index, rule) in rules.iter().enumerate() {
        let path = &format!("/rules/{index}");
        is(rule.is_object(), path, "be object")?;
        let status = of(rule, path, "status")?;
        let filter = of(rule, path, "filter")?;
        let expiration = of(rule, path, "noncurrentVersionExpiration")?;
        is(rule["id"].is_string() || rule.get("id").is_none(), &format!("{path}/id"), "be string")?;
        let one = status == "Enabled" || status == "Disabled";
        is(one, &format!("{path}/status"), "be equal to one of the allowed values")?;
        is(filter.is_object(), &format!("{path}/filter"), "be object")?;
        let path = &format!("{path}/noncurrentVersionExpiration");
        is(expiration.is_object(), path, "be object")?;
        of(&expiration, path, "noncurrentDays")?;
        for field in ["noncurrentDays", "newerNoncurrentVersions"] {
            let whole =
                expiration.get(field).is_none_or(|n| n.as_f64().is_some_and(|n| n.fract() == 0.0));
            is(whole, &format!("{path}/{field}"), "be integer")?;
        }
    }
    Ok(())
}

/// The configuration as it is kept: every rule with an id, and with nothing that would not be carried out.
pub fn read(given: &Value) -> Result<Value, Problem> {
    let malformed = |text: String| Err(Problem::Malformed(text));
    only(given, &["rules"], "Lifecycle configuration")?;
    let rules = given["rules"].as_array().filter(|rules| (1..=RULES).contains(&rules.len()));
    let Some(rules) = rules else {
        return malformed(format!(
            "Lifecycle configuration must contain between 1 and {RULES} rules"
        ));
    };
    let mut read = vec![];
    for (rule, number) in rules.iter().zip(1..) {
        let of = format!("Rule {number}");
        only(rule, &["id", "status", "filter", "noncurrentVersionExpiration"], &of)?;
        let id = rule["id"].as_str().unwrap_or_default();
        if id.encode_utf16().count() > ID {
            return Err(Problem::Argument(format!("{of} ID must be {ID} characters or fewer")));
        }
        if id.chars().any(|c| c < ' ' && !"\t\n\r".contains(c) || "\u{fffe}\u{ffff}".contains(c)) {
            let text = format!("{of} ID must contain only valid XML 1.0 characters");
            return Err(Problem::Argument(text));
        }
        let status = &rule["status"];
        if status != "Enabled" && status != "Disabled" {
            return malformed(format!("{of} Status must be Enabled or Disabled"));
        }
        let expiration = &rule["noncurrentVersionExpiration"];
        if expiration.is_null() {
            let text = format!("{of} must contain NoncurrentVersionExpiration");
            return Err(Problem::Request(text));
        }
        let (days, newer) = ("noncurrentDays", "newerNoncurrentVersions");
        only(expiration, &[days, newer], &format!("{of} expiration"))?;
        let mut kept = Map::new();
        let most = i32::MAX as u64;
        let days_are =
            "'NoncurrentDays' for NoncurrentVersionExpiration action must be a positive integer";
        let given = whole(&expiration[days]).filter(|days| *days > 0);
        let given = given.ok_or_else(|| Problem::Argument(days_are.into()))?;
        if given > most {
            let text = format!("The integer value must be less than or equal to {most}.");
            return Err(Problem::Argument(text));
        }
        kept.insert(days.into(), given.into());
        if let Some(given) = expiration.get(newer) {
            let given = whole(given).filter(|given| (1..=NEWER).contains(given));
            let given = given.ok_or_else(|| {
                let text = "'NewerNoncurrentVersions' for NoncurrentVersionExpiration action must be an integer between 1 and 100";
                Problem::Argument(text.into())
            })?;
            kept.insert(newer.into(), given.into());
        }
        let filter = &rule["filter"];
        if filter.is_null() {
            return malformed(format!("{of} must contain Filter"));
        }
        // An empty one says that the rule is for every object. There are no others.
        if ![json!(""), json!({}), json!({ "prefix": "" })].contains(filter) {
            let text = format!("{of} uses a lifecycle filter that is not supported in v1");
            return Err(Problem::Request(text));
        }
        read.push(json!({ "id": id, "status": status, "filter": {}, "noncurrentVersionExpiration": kept }));
    }
    name(&mut read)?;
    Ok(json!({ "rules": read }))
}

fn only(given: &Value, fields: &[&str], what: &str) -> Result<(), Problem> {
    let Some(given) = given.as_object() else {
        return Err(Problem::Malformed(format!("{what} must be an object")));
    };
    let Some(field) = given.keys().find(|field| !fields.contains(&field.as_str())) else {
        return Ok(());
    };
    let text = format!("{what} contains unsupported field {field}");
    // Those that S3 has.
    let known = [
        "abortIncompleteMultipartUpload",
        "expiration",
        "noncurrentVersionTransition",
        "prefix",
        "transition",
    ];
    Err(if known.contains(&field.as_str()) {
        Problem::Request(text)
    } else {
        Problem::Malformed(text)
    })
}

/// A number, or as XML has it the text of one.
fn whole(given: &Value) -> Option<u64> {
    match given {
        Value::String(text) => text.trim().parse().ok(),
        // `3.0` is whole as well.
        number => number.as_f64().filter(|n| *n >= 0.0 && n.fract() == 0.0).map(|n| n as u64),
    }
}

/// Rules without an id get one made of what they say, which is Supabase's.
fn name(rules: &mut [Value]) -> Result<(), Problem> {
    let mut known = HashSet::new();
    for rule in rules.iter() {
        let id = rule["id"].as_str().unwrap_or_default();
        if !id.is_empty() && !known.insert(id.to_owned()) {
            let text = "Rule ID must be unique. Found same ID for more than one rule";
            return Err(Problem::Argument(text.into()));
        }
    }
    let mut taken = HashMap::<String, usize>::new();
    for rule in rules.iter_mut().filter(|rule| rule["id"] == "") {
        let expiration = &rule["noncurrentVersionExpiration"];
        // Its keys come sorted.
        let said = format!(
            r#"{{"filter":{{}},"noncurrentVersionExpiration":{expiration},"status":{}}}"#,
            rule["status"]
        );
        let digest =
            Sha256::digest(said).iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let next = taken.entry(digest.clone()).or_default();
        let id = loop {
            let id =
                if *next == 0 { format!("rule-{digest}") } else { format!("rule-{digest}-{next}") };
            *next += 1;
            if known.insert(id.clone()) {
                break id;
            }
        };
        rule["id"] = id.into();
    }
    Ok(())
}

/// A rule that is on: versions replaced before this go, but for so many of the latest.
type Limit = (DateTime<Utc>, i64);

fn limits(configuration: &Value, now: DateTime<Utc>) -> Vec<Limit> {
    let rules = configuration["rules"].as_array().into_iter().flatten();
    let on = rules.filter(|rule| rule["status"] == "Enabled");
    let limits = on.filter_map(|rule| {
        let expiration = &rule["noncurrentVersionExpiration"];
        // Whole days, from midnight on.
        let today = now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
        let before = today.checked_sub_days(Days::new(whole(&expiration["noncurrentDays"])?))?;
        // PostgreSQL's time begins later than this one's, and versions' later than either.
        let before = before.max(DateTime::UNIX_EPOCH);
        Some((before, expiration["newerNoncurrentVersions"].as_i64().unwrap_or(0)))
    });
    limits.collect()
}

impl Storage {
    pub async fn lifecycle(
        &self,
        caller: &Caller,
        operation: &str,
        bucket: &str,
    ) -> Result<Value, StorageError> {
        let mut tx = self.begin(caller, operation).await?;
        let kept: Option<Option<Value>> =
            sqlx::query_scalar("select lifecycle_configuration from storage.buckets where id = $1")
                .bind(bucket)
                .fetch_optional(&mut *tx)
                .await?;
        kept.ok_or_else(StorageError::no_bucket)?.ok_or_else(|| {
            let message = "The lifecycle configuration does not exist";
            StorageError::s3(404, "NoSuchLifecycleConfiguration", message)
        })
    }

    pub async fn set_lifecycle(
        &self,
        caller: &Caller,
        operation: &str,
        bucket: &str,
        rules: Option<&Value>,
    ) -> Result<(), StorageError> {
        // storage-api tells by the second that what it began to carry out is no longer asked for.
        let update = || {
            let update = sqlx::query(
                "update storage.buckets set lifecycle_configuration = $2,
                   lifecycle_configuration_generation = case
                     when lifecycle_configuration = $2 then lifecycle_configuration_generation
                     when $2 is not null then gen_random_uuid() end
                 where id = $1",
            );
            update.bind(bucket).bind(rules)
        };
        let mut tx = self.begin(&Caller::service(), operation).await?;
        // What the attempt finds is still so when the service does it.
        let lock = sqlx::query("select from storage.buckets where id = $1 for update");
        lock.bind(bucket).execute(&mut *tx).await?;
        let mut attempt = tx.begin().await?;
        become_caller(&mut attempt, caller).await?;
        match update().execute(&mut *attempt).await {
            Ok(updated) if updated.rows_affected() == 0 => return Err(StorageError::no_bucket()),
            // Where storage-api has been, a trigger says so once policies have let the caller through.
            Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("PST01") => {}
            tried => _ = tried?,
        }
        attempt.rollback().await?;
        update().execute(&mut *tx).await?;
        Ok(tx.commit().await?)
    }

    /// Removes the versions whose time is over.
    async fn expire(&self, now: DateTime<Utc>) -> Result<(), StorageError> {
        let service = Caller::service();
        let buckets: Vec<(String, Value)> = sqlx::query_as(
            "select id, lifecycle_configuration from storage.buckets where lifecycle_configuration is not null",
        )
        .fetch_all(&mut *self.begin(&service, EXPIRE).await?)
        .await?;
        for (bucket, configuration) in buckets {
            // What is wrong with one is in the log, and keeps nothing from the others.
            let _ = self.expire_in(&bucket, &configuration, now).await;
        }
        Ok(())
    }

    async fn expire_in(
        &self,
        bucket: &str,
        configuration: &Value,
        now: DateTime<Utc>,
    ) -> Result<(), StorageError> {
        let service = Caller::service();
        let (before, but): (Vec<_>, Vec<_>) = limits(configuration, now).into_iter().unzip();
        let names: Vec<String> = sqlx::query_scalar(
            "select distinct name from storage.objects
             where bucket_id = $1 and archived_at < (select max(before) from unnest($2) before)",
        )
        .bind(bucket)
        .bind(&before)
        .fetch_all(&mut *self.begin(&service, EXPIRE).await?)
        .await?;
        for names in names.chunks(AT_ONCE) {
            let mut tx = self.begin(&service, EXPIRE).await?;
            let places: Vec<_> = names.iter().map(|name| (bucket, &**name)).collect();
            versions::lock(&mut tx, &places).await?;
            // The rules may have been withdrawn since they were read. From here on that waits.
            let still = "select from storage.buckets where id = $1 and lifecycle_configuration = $2 for share";
            let still = sqlx::query(still).bind(bucket).bind(configuration);
            if still.fetch_optional(&mut *tx).await?.is_none() {
                return Ok(());
            }
            let rows = sqlx::query_scalar(
                "delete from storage.objects it using (
                   select id, archived_at, row_number() over (partition by name order by archived_at desc) - 1 as newer
                   from storage.objects
                   where bucket_id = $1 and name collate \"C\" = any($2) and archived_at is not null
                 ) old, unnest($3::timestamptz[], $4::bigint[]) rule (before, but)
                 where it.id = old.id and old.archived_at < rule.before and old.newer >= rule.but
                 returning to_jsonb(it) - 'path_tokens'",
            )
            .bind(bucket)
            .bind(names)
            .bind(&before)
            .bind(&but)
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            self.clear(bucket, Gone::of(rows)).await;
        }
        Ok(())
    }
}

/// Now and then for as long as the service is there.
pub async fn carry_out(storage: Weak<Storage>) {
    while let Some(storage) = storage.upgrade() {
        // What went wrong is in the log, and the next time is soon.
        let _ = storage.expire(Utc::now()).await;
        drop::<Arc<Storage>>(storage);
        tokio::time::sleep(EVERY).await;
    }
}

const EXPIRE: &str = "storage.lifecycle.expire";
const EVERY: Duration = Duration::from_secs(3600);
/// Names whose versions go in one transaction.
const AT_ONCE: usize = 200;
