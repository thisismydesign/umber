//! Whether what a client wants to watch can be, found out before anything changes, in the reference's words.
//!
//! It is asked on the connections that requests use, so in few questions whatever the client brings, and few at a time.

use std::collections::BTreeMap;

use sqlx::postgres::PgConnection;
use sqlx::{AssertSqlSafe, Connection, Error, FromRow};

use super::super::database::is_mistake;
use super::pattern::Pattern;
use super::watch::{Filter, Watch};
use super::{Changes, PATIENCE, Watcher, within};
use crate::db::{self, Caller};

const MOST_VALUES: i32 = 100;
/// The types that patterns are for, by their names in PostgreSQL.
pub const TEXTS: [&str; 5] = ["text", "varchar", "bpchar", "name", "citext"];

pub enum Problem {
    /// With what was asked for.
    Wrong(String),
    /// The database did not answer.
    Unanswered,
}

/// A column that a client names, in the tables that a watch covers.
#[derive(FromRow)]
struct Named {
    /// Of the name among all of them, from one.
    place: i64,
    /// None when there is no such column, or none that the caller may read.
    r#type: Option<String>,
    typname: Option<String>,
    /// For a message.
    type_name: Option<String>,
    /// Whether the publication has it. That it has generated ones, PostgreSQL 15 only says.
    is_published: bool,
}

/// What is wrong, and with which of the watches.
type Wrong = (usize, String);

fn raised(reason: &str) -> String {
    format!("ERROR P0001 (raise_exception) {reason}")
}

fn refused(watch: &Watch, reason: &str) -> Problem {
    let message = "Unable to subscribe to changes with given parameters. An exception happened so please check your \
                   connect parameters";
    Problem::Wrong(format!("{message}: {}. Exception: {reason}", watch.describe()))
}

impl Named {
    /// What is wrong with a filter on this column, as far as PostgreSQL need not read its value.
    fn misuse(&self, filter: &Filter) -> Option<String> {
        let Filter { operator, value, .. } = filter;
        let (typname, name) = (
            self.typname.as_deref().unwrap_or_default(),
            self.type_name.as_deref().unwrap_or_default(),
        );
        if filter.is_pattern() {
            if !TEXTS.contains(&typname) {
                return Some(format!(
                    "operator {operator} requires a text-compatible column type, got {name}"
                ));
            }
            let wrong = Pattern::read(operator, value, false).err();
            return wrong.map(|reason| {
                format!("invalid regular expression for {operator} filter: {reason}")
            });
        }
        match *operator {
            "is" if !["null", "true", "false", "unknown"].contains(&value.as_str()) => {
                Some("invalid value for is filter: must be null, true, false, or unknown".into())
            }
            "is" if value != "null" && typname != "bool" => {
                Some(format!("is {value} filter requires a boolean column, got {name}"))
            }
            _ => None,
        }
    }

    /// What is wrong with naming this column at all.
    fn absence(&self, name: &str, what: &str) -> Option<String> {
        if self.r#type.is_none() {
            return Some(format!("invalid column for {what} {name}"));
        }
        let unpublished = "is not in what the publication supabase_realtime has of the table; a generated one takes \
                           PostgreSQL 18 and its publish_generated_columns = stored";
        (!self.is_published).then(|| format!("column {name} {unpublished}"))
    }
}

impl Changes {
    pub async fn check(&self, watcher: &Watcher) -> Result<(), Problem> {
        self.refusal().await?;
        let _turn = self.checks.acquire().await;
        let watches: Vec<_> = watcher.watches.iter().map(|(_, watch)| watch).collect();
        let checked = async {
            let mut tx = db::begin_as(&self.pool, &Caller::service()).await?;
            let set = "set local statement_timeout = '2s'; set local timezone = 'UTC'";
            sqlx::raw_sql(set).execute(&mut *tx).await?;
            find_wrong(&mut tx, &watches, &watcher.asker().caller.role).await
        };
        match within(PATIENCE, checked).await {
            Ok(None) => Ok(()),
            Ok(Some((n, reason))) if reason.is_empty() => {
                let message = "Unable to subscribe to changes with given parameters. Please check Realtime is enabled \
                               for the given connect parameters";
                Err(Problem::Wrong(format!("{message}: {}", watches[n].describe())))
            }
            Ok(Some((n, reason))) => Err(refused(watches[n], &reason)),
            Err(error) => {
                tracing::warn!(%error, "cannot check what a client wants to watch");
                Err(Problem::Unanswered)
            }
        }
    }
}

/// In PostgreSQL's words, when it is about what was asked and not the server's own trouble.
fn mistake(error: Error) -> Result<String, Error> {
    let is_mistake = is_mistake(&error);
    let words = error.as_database_error().filter(|_| is_mistake);
    let words = words.map(|e| format!("ERROR {} {}", e.code().unwrap_or_default(), e.message()));
    words.ok_or(error)
}

/// The first watch that comes to nothing, and why; no reason when it covers no table.
async fn find_wrong(
    db: &mut PgConnection,
    watches: &[&Watch],
    role: &str,
) -> Result<Option<Wrong>, Error> {
    // Not by `regclass`, for which one needs to be let into the schema.
    const PUBLISHED: &str = "published as materialized (
        select schemaname, tablename, attnames, pg_class.oid from pg_publication_tables
        join pg_namespace on nspname = schemaname
        join pg_class on relnamespace = pg_namespace.oid and relname = tablename
        where pubname = 'supabase_realtime'
      )";
    const COVERS: &str = "(wanted.schema = '*' or schemaname like wanted.schema escape '')
        and (wanted.table = '*' or tablename like wanted.table escape '')";
    let (schemas, tables): (Vec<_>, Vec<_>) =
        watches.iter().map(|watch| (watch.schema.as_str(), watch.table.as_str())).unzip();
    let nothing = format!(
        "with {PUBLISHED} select place from unnest($1::text[], $2::text[]) with ordinality as wanted (schema, \"table\", place)
         where not exists (select from published where {COVERS}) order by place limit 1"
    );
    let nothing = sqlx::query_scalar(AssertSqlSafe(nothing)).bind(&schemas).bind(&tables);
    let nothing: Option<i64> = nothing.fetch_optional(&mut *db).await?;
    let mut wrong: Option<Wrong> = nothing.map(|place| (place as usize - 1, String::new()));
    let mut first = |n: usize, reason: String| {
        if wrong.as_ref().is_none_or(|(before, _)| n < *before) {
            wrong = Some((n, reason));
        }
    };

    // Every column that is named, with the filter that does.
    let mut names: Vec<(usize, &str, Option<&Filter>)> = vec![];
    for (n, watch) in watches.iter().enumerate() {
        names.extend(watch.filters.iter().map(|filter| (n, filter.column.as_str(), Some(filter))));
        names.extend(watch.select.iter().flatten().map(|name| (n, name.as_str(), None)));
    }
    if names.is_empty() {
        return Ok(wrong);
    }
    let columns = format!(
        "with {PUBLISHED}
         select distinct place, quote_ident(nspname) || '.' || quote_ident(typname) as type, typname::text,
           format_type(pg_type.oid, null) as type_name, coalesce(wanted.name = any (attnames)
             and (attgenerated = '' or current_setting('server_version_num')::integer >= 180000), false) as is_published
         from unnest($1::text[], $2::text[], $3::text[]) with ordinality as wanted (schema, \"table\", name, place)
         join published on {COVERS}
         left join lateral (
           select atttypid, attgenerated from pg_attribute where attrelid = published.oid and attname = wanted.name and attnum > 0
             and not attisdropped and has_column_privilege($4, attrelid, attnum, 'select')
         ) as found on true
         left join pg_type on pg_type.oid = atttypid left join pg_namespace on pg_namespace.oid = typnamespace
         order by place"
    );
    let of = |all: &[&str]| names.iter().map(|(n, ..)| all[*n].to_owned()).collect::<Vec<_>>();
    let columns = sqlx::query_as(AssertSqlSafe(columns)).bind(of(&schemas)).bind(of(&tables));
    let columns = columns.bind(names.iter().map(|(_, name, _)| *name).collect::<Vec<_>>());
    let columns: Vec<Named> = match columns.bind(role).fetch_all(&mut *db).await {
        Ok(columns) => columns,
        Err(error) => {
            let words = mistake(error)?;
            first(names[0].0, words);
            return Ok(wrong);
        }
    };
    // By what is to be read as what, the first watch it is for.
    let mut values: BTreeMap<(String, &str), usize> = BTreeMap::new();
    for column in &columns {
        let (n, name, filter) = names[column.place as usize - 1];
        let what = if filter.is_some() { "filter" } else { "select" };
        let misuse = || filter.and_then(|filter| column.misuse(filter));
        if let Some(reason) = column.absence(name, what).or_else(misuse) {
            first(n, raised(&reason));
        } else if let (Some(filter), Some(kind)) = (filter, &column.r#type)
            && !filter.is_pattern()
            && filter.operator != "is"
        {
            let kind = if filter.operator == "in" { format!("{kind}[]") } else { kind.clone() };
            values.entry((kind, &filter.value)).or_insert(n);
        }
    }
    let mut values: Vec<_> = values.into_iter().collect();
    values.sort_by_key(|(_, n)| *n);
    let counts = match read_values(db, &values).await {
        Err(error) => {
            // Of which it was, that says nothing.
            let mut words = mistake(error)?;
            let mut alone = values.chunks(1);
            let mut n = 0;
            while let Some(one) = alone.next().filter(|_| n == 0) {
                if let Err(error) = read_values(db, one).await {
                    (n, words) = (one[0].1 + 1, mistake(error)?);
                }
            }
            first(n.saturating_sub(1), words);
            vec![]
        }
        counts => counts?,
    };
    for (count, (_, n)) in counts.iter().zip(&values) {
        if *count > MOST_VALUES {
            first(*n, raised(&format!("too many values for `in` filter. Maximum {MOST_VALUES}")));
        }
    }
    Ok(wrong)
}

/// Has PostgreSQL read each value as what it is compared with; how many there are, of a list.
async fn read_values(
    db: &mut PgConnection,
    values: &[((String, &str), usize)],
) -> Result<Vec<i32>, Error> {
    let read = values.iter().enumerate().map(|(n, ((kind, _), _))| {
        let count = if kind.ends_with("[]") { "cardinality" } else { "num_nulls" };
        format!("{count}(${}::text::{kind})", n + 1)
    });
    let sql = format!("select array[{}]::integer[]", read.collect::<Vec<_>>().join(", "));
    // What fails would end the transaction.
    let mut attempt = db.begin().await?;
    let mut query = sqlx::query_scalar(AssertSqlSafe(sql));
    for ((_, value), _) in values {
        query = query.bind(*value);
    }
    let read = query.fetch_one(&mut *attempt).await;
    attempt.rollback().await?;
    read
}
