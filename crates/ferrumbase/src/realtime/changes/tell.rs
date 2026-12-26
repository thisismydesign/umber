//! Finds out who may see each change, and tells them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::error::DatabaseError;
use sqlx::postgres::PgConnection;
use sqlx::{AssertSqlSafe, Error, FromRow};
use tokio::task::yield_now;
use tokio::time::sleep;

use super::super::database::Snapshot;
use super::super::hub::Queued;
use super::backlog::{Backlog, Change};
use super::check::TEXTS;
use super::pattern::{Pattern, Work};
use super::wal::{self, Cell, Relation};
use super::watch::{Event, Filter, Watch};
use super::{Asker, Changes, PATIENCE, Watcher, within};

/// Between looks at whether others see a transaction, which is a moment after PostgreSQL has written its end.
const MOMENT: Duration = Duration::from_millis(5);
/// For a question, on which PostgreSQL itself gives up sooner.
const ASKING: Duration = Duration::from_secs(10);
/// Callers whose policies are asked at once.
const ASKERS: usize = 200;
/// Callers in a page whose policies may take too long, before the others' are not asked any more.
const LATE: usize = 2;
/// What matching patterns may take for a page, by the clients of one connection: some 40 ms.
const WORK: u64 = 5_000_000;
/// Of that, by the character: a pattern that takes more is itself to blame when it is not enough, and not the text.
const COSTLY: u64 = 300;
/// Bytes of rows that are matched together, before longer ones.
const SHORT_ROW: usize = 8192;
/// Bytes of messages kept to be sent again, by the longest.
const KINDS: usize = 16;
/// Bytes of a column that is told although the whole is too long.
const SHORT: usize = 64;

/// A column as it is now, which is what tells who may read it.
#[derive(FromRow)]
struct Column {
    name: String,
    /// As it is called in messages.
    typname: String,
    type_oid: i64,
    /// In full, for a cast.
    r#type: String,
    /// The type that decides how it is written in JSON: what a domain is made of, and text for an enum.
    written_as: String,
    is_key: bool,
    /// The roles, of those asked for, that may, and that the server may take on.
    readable_by: Vec<String>,
}

struct Table {
    /// In full.
    name: String,
    has_policies: bool,
    columns: Vec<Column>,
}

/// What a change held, by column, in JSON.
#[derive(Default)]
struct Told {
    new: BTreeMap<String, String>,
    old: BTreeMap<String, String>,
}

/// What the policies answer to one of those asked about.
#[derive(FromRow)]
struct Answer {
    changes: Option<Vec<i64>>,
    /// PostgreSQL's code for why they failed, and its words.
    state: Option<String>,
    problem: Option<String>,
}

/// Which changes, by their place in the page.
type Which = BTreeSet<usize>;

/// Which changes a filter holds for.
#[derive(Default)]
struct Held {
    holds: Which,
    /// Of these that is not known, as they took too long.
    unknown: Which,
}

impl Table {
    async fn read(db: &mut PgConnection, oid: u32, roles: &[&str]) -> Result<Option<Self>, Error> {
        const TABLE: &str = "select format('%I.%I', nspname, relname), relrowsecurity
            from pg_class join pg_namespace on pg_namespace.oid = relnamespace where pg_class.oid = $1::int8::oid";
        const COLUMNS: &str = "
            select attname::text as name, pg_type.typname::text, atttypid::int8 as type_oid, format('%I.%I', nspname, pg_type.typname) as type,
              coalesce(attnum = any (conkey), false) as is_key,
              case when base.typtype = 'e' then 'pg_catalog.text' else format('%I.%I', base.schema, base.typname) end
                as written_as,
              array(select rolname::text from pg_roles where rolname = any ($2::text[])
                and pg_has_role(session_user, pg_roles.oid, 'member')
                and has_column_privilege(pg_roles.oid, attrelid, attnum, 'select')) as readable_by
            from pg_attribute join pg_type on pg_type.oid = atttypid join pg_namespace on pg_namespace.oid = typnamespace
            left join pg_constraint on conrelid = attrelid and contype = 'p'
            cross join lateral (
              with recursive made_of as (
                select pg_type.oid, pg_type.typtype, pg_type.typbasetype
                union all
                select of.oid, of.typtype, of.typbasetype from made_of join pg_type of on of.oid = made_of.typbasetype
                where made_of.typtype = 'd'
              )
              select type.typname, type.typtype, type.typnamespace::regnamespace::name as schema
              from made_of join pg_type type using (oid) where type.typtype <> 'd'
            ) base
            where attrelid = $1::int8::oid and attnum > 0 and not attisdropped order by attnum";
        let table = sqlx::query_as(TABLE).bind(i64::from(oid)).fetch_optional(&mut *db);
        let Some((name, has_policies)) = within(ASKING, table).await? else { return Ok(None) };
        let columns = sqlx::query_as(COLUMNS).bind(i64::from(oid)).bind(roles).fetch_all(db);
        Ok(Some(Self { name, has_policies, columns: within(ASKING, columns).await? }))
    }

    fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|column| column.name == name)
    }

    fn keys(&self) -> impl Iterator<Item = &Column> {
        self.columns.iter().filter(|column| column.is_key)
    }

    /// Why nobody of a role can be told of what was added or changed.
    fn refusal(&self, role: &String) -> Option<&'static str> {
        if self.keys().next().is_none() {
            return Some("Error 400: Bad Request, no primary key");
        }
        let readable = self.keys().all(|column| column.readable_by.contains(role));
        (!readable).then_some("Error 401: Unauthorized")
    }
}

impl Change {
    /// Stands for changes that were left out.
    fn is_left_out(&self) -> bool {
        self.new.is_none() && self.old.is_none()
    }

    /// The column as it was then.
    fn was(&self, name: &str) -> Option<&wal::Column> {
        self.relation.columns.iter().find(|column| column.name == name)
    }

    /// What a column holds after the change, or before it was deleted; none when that is not known.
    fn cell(&self, name: &str) -> Option<&Cell> {
        let at = self.relation.columns.iter().position(|column| column.name == name)?;
        let old = || self.old.as_ref()?.get(at).filter(|_| self.relation.columns[at].identifies);
        let known = |cell: &&Cell| **cell != Cell::Unchanged;
        let new = self.new.as_ref().and_then(|new| new.get(at));
        new.filter(known).or_else(|| old().filter(known))
    }

    /// What a column that identifies the row held before the change.
    fn before(&self, name: &str) -> Option<&Cell> {
        let at = self.relation.columns.iter().position(|column| column.name == name)?;
        let row = self.old.as_ref().or(self.new.as_ref())?;
        row.get(at).filter(|cell| self.relation.columns[at].identifies && **cell != Cell::Unchanged)
    }
}

/// How a value is written in JSON, when that takes no asking.
fn written(kind: &str, text: &str) -> Option<String> {
    let is_plain = || text.bytes().all(|byte| byte.is_ascii_digit() || b"-.".contains(&byte));
    match kind.strip_prefix("pg_catalog.")? {
        "text" | "\"varchar\"" | "varchar" | "bpchar" | "name" | "uuid" => {
            Some(json!(text).to_string())
        }
        "bool" => Some(json!(text == "t").to_string()),
        "bytea" => Some(json!(text.trim_start_matches("\\x")).to_string()),
        "int2" | "int4" | "int8" | "numeric" | "float4" | "float8" if is_plain() => {
            Some(text.into())
        }
        "jsonb" => Some(text.into()),
        _ => None,
    }
}

/// `value` is a column's, `wanted` a filter's.
fn condition(operator: &str, on_boolean: bool) -> &'static str {
    match operator {
        "eq" => "value = wanted",
        "neq" => "value <> wanted",
        "lt" => "value < wanted",
        "lte" => "value <= wanted",
        "gt" => "value > wanted",
        "gte" => "value >= wanted",
        "in" => "value = any (wanted)",

        "is" if on_boolean => {
            "case wanted when 'null' then value is null when 'true' then value is true
               when 'false' then value is false else value is unknown end"
        }
        "is" => "value is null",
        _ => "value is distinct from wanted",
    }
}

/// Tells what PostgreSQL refuses to do from a connection that fails.
fn refused<T>(answer: Result<T, Error>) -> Result<Result<T, Box<dyn DatabaseError>>, Error> {
    match answer {
        Err(Error::Database(error)) => Ok(Err(error)),
        answer => answer.map(Ok),
    }
}

/// Which of `changes` each of `filters` holds for; none for one that PostgreSQL cannot apply.
async fn filter<'a>(
    db: &mut PgConnection,
    table: &Table,
    changes: &[(usize, &Change)],
    mut filters: Vec<&'a Filter>,
) -> Result<HashMap<&'a Filter, Option<Held>>, Error> {
    let mut found: HashMap<_, _> = filters.iter().map(|filter| (*filter, None)).collect();
    // A pattern here is on a column that is no text any more.
    filters.retain(|filter| !filter.is_pattern() && table.column(&filter.column).is_some());
    let alike = |filter: &&Filter| (filter.column.clone(), filter.operator, filter.negated);
    filters.sort_by_cached_key(alike);
    // One that fails is found by halves.
    let mut left = vec![filters];
    left.retain(|filters| !filters.is_empty());
    while let Some(mut filters) = left.pop() {
        // One question for all, however many kinds of them there are.
        let (mut parts, mut given) = (vec![], vec![]);
        let mut from = 0;
        for same in filters.chunk_by(|one, next| alike(one) == alike(next)) {
            let Filter { column, operator, negated, .. } = same[0];
            let Some(column) = table.column(column) else { continue };
            let kind = &column.r#type;
            let wanted = match *operator {
                "in" => format!("{kind}[]"),
                "is" => "text".into(),
                _ => kind.clone(),
            };
            let condition = condition(operator, column.typname == "bool");
            let holds = if *negated { format!("not ({condition})") } else { condition.into() };
            let n = given.len() * 3;
            parts.push(format!(
                "select {from} + filter as filter, change from (
                   select text::{kind} as value, change from unnest(${}::text[], ${}::int8[]) as given (text, change) offset 0
                 ) as changes, (
                   select text::{wanted} as wanted, filter from unnest(${}::text[]) with ordinality as given (text, filter)
                   offset 0
                 ) as filters where {holds}",
                n + 1,
                n + 2,
                n + 3
            ));
            let cells =
                changes.iter().filter_map(|(at, change)| Some((*at, change.cell(&column.name)?)));
            let (at, cells): (Vec<_>, Vec<_>) =
                cells.map(|(at, cell)| (at as i64, cell.text())).unzip();
            given.push((cells, at, same.iter().map(|one| &one.value).collect::<Vec<_>>()));
            from += same.len();
        }
        let sql = parts.join(" union all ");
        let mut query = sqlx::query_as(AssertSqlSafe(sql));
        for (cells, at, wanted) in given {
            query = query.bind(cells).bind(at).bind(wanted);
        }
        let answer: Result<Vec<(i64, i64)>, _> =
            refused(within(ASKING, query.fetch_all(&mut *db)).await)?;
        match answer {
            Ok(pairs) => {
                found.extend(filters.iter().map(|filter| (*filter, Some(Held::default()))));
                for (filter, change) in pairs {
                    let held = found.entry(filters[filter as usize - 1]).or_default();
                    held.get_or_insert_default().holds.insert(change as usize);
                }
            }
            Err(error) if filters.len() == 1 => {
                tracing::warn!(%error, column = filters[0].column, "a filter of a client's does not work");
            }
            Err(_) => {
                left.push(filters.split_off(filters.len() / 2));
                left.push(filters);
            }
        }
    }
    Ok(found)
}

/// Which of `changes` patterns hold for, each with those who filter by it; and whose own patterns take too long.
///
/// The shorter rows come first, so a long one takes nothing from the others.
async fn match_patterns<'a>(
    table: &Table,
    changes: &[(usize, &Change)],
    patterns: Vec<(&'a Filter, BTreeSet<usize>)>,
    watchers: &[Arc<Watcher>],
    longest: usize,
) -> (HashMap<&'a Filter, Held>, Vec<(usize, &'a str)>) {
    let mut held: HashMap<_, Held> = HashMap::new();
    let mut to_blame = vec![];
    let connection = |w: &usize| Arc::as_ptr(&watchers[*w].outbox).addr();
    let mut spent: HashMap<_, u64> = HashMap::new();
    let mut by_size: BTreeMap<u32, Vec<_>> = BTreeMap::new();
    for one in changes {
        by_size.entry(one.1.size.max(SHORT_ROW).ilog2()).or_default().push(one);
    }
    for rows in by_size.values() {
        for (one, who) in &patterns {
            let Filter { column, operator, value, negated } = one;
            let left = |w: &usize| WORK - spent.get(&connection(w)).copied().unwrap_or_default();
            let work = who.iter().map(left).max().unwrap_or_default();
            let any_case = table.column(column).is_some_and(|column| column.typname == "citext");
            // Read anew each time, since kept they would take much memory.
            let pattern = (work > 0).then(|| Pattern::read(operator, value, any_case));
            let pattern = pattern.and_then(Result::ok);
            let read = pattern.as_ref().map_or(0, Pattern::work);
            let mut own = Work::of(work.saturating_sub(read));
            let held = held.entry(*one).or_default();

            for (at, change) in rows {
                let Some(text) = change.cell(column).and_then(Cell::text) else { continue };
                let pattern = pattern.as_ref().filter(|_| text.len() <= longest && own.left > 0);
                match pattern.and_then(|pattern| pattern.matches(text, &mut own)) {
                    Some(matches) => held.holds.extend((matches != *negated).then_some(*at)),
                    None => held.unknown.extend([*at]),
                }
            }
            let taken = work - own.left;
            for connection in who.iter().map(connection).collect::<BTreeSet<_>>() {
                let spent = spent.entry(connection).or_default();
                *spent = WORK.min(*spent + taken);
            }
            if taken / (own.characters + 1) > COSTLY {
                let who = who.iter().filter(|w| spent[&connection(w)] == WORK);
                to_blame.extend(who.map(|w| (*w, column.as_str())));
            }
            yield_now().await;
        }
    }
    (held, to_blame)
}

/// Which changes the policies let each of `askers` see, of those it is asked about, as the rows are now. In the same order;
/// none for one of whom that could not be found out.
async fn allowed(
    db: &mut PgConnection,
    table: &Table,
    changes: &[(usize, &Change)],
    askers: &[(&Asker, Which)],
) -> Result<Vec<Option<Which>>, Error> {
    let mut seen = vec![None; askers.len()];
    let keys = table.keys().enumerate().map(|(n, column)| {
        let name = column.name.replace('"', "\"\"");
        format!("row.\"{name}\" = (asked->>{})::{}", n + 1, column.r#type)
    });
    let prepare = format!(
        "prepare ferrumbase_seen (jsonb) as select array(
           select (asked->>0)::bigint from jsonb_array_elements($1) as given (asked)
           where exists (select from {} as row where {})
         )",
        table.name,
        keys.collect::<Vec<_>>().join(" and ")
    );
    let prepare = sqlx::raw_sql(AssertSqlSafe(prepare)).execute(&mut *db);
    if let Err(error) = refused(within(ASKING, prepare).await)? {
        tracing::warn!(%error, table = table.name, "cannot ask who may see changes, so nobody is told");
        return Ok(seen);
    }
    let row = |(at, change): &(usize, &Change)| {
        let keys = table.keys().map(|key| json!(change.cell(&key.name).and_then(Cell::text)));
        (*at, std::iter::once(json!(at)).chain(keys).collect::<Value>())
    };
    let rows: HashMap<_, _> = changes.iter().map(row).collect();
    let (mut from, mut late, mut problem) = (0, 0, None);
    while from < askers.len() && late < LATE {
        let asked = askers[from..].iter().take(ASKERS).map(|(asker, which)| {
            json!({
                "role": asker.caller.role, "claims": asker.caller.claims.to_string(),
                "sub": asker.caller.user_id(), "rows": which.iter().map(|at| &rows[at]).collect::<Vec<_>>(),
            })
        });
        let asked: Value = asked.collect();
        let query = sqlx::query_as("select changes, state, problem from realtime.may_see($1)");
        let answers = within(ASKING, query.bind(asked).fetch_all(&mut *db)).await?;
        for Answer { changes, state, problem: reason } in answers {
            // Not the policy's answer, but the lack of one: it took too long, or something was locked.
            let is_none = state.is_some_and(|state| ["40", "55", "57"].contains(&&state[..2]));
            let changes = changes.into_iter().flatten().map(|at| at as usize);
            seen[from] = (!is_none).then(|| changes.collect());
            (from, late) = (from + 1, late + usize::from(is_none));
            problem = problem.or(reason);
        }
    }
    if let Some(problem) = problem {
        let table = &table.name;
        tracing::warn!(problem, table, "the policies on a table failed, so some are not told");
    }
    within(PATIENCE, sqlx::raw_sql("deallocate ferrumbase_seen").execute(db)).await?;
    Ok(seen)
}

/// What the changes held, in JSON.
async fn write(
    db: &mut PgConnection,
    table: &Table,
    changes: &[(usize, &Change)],
) -> Result<HashMap<usize, Told>, Error> {
    let mut told: HashMap<usize, Told> = HashMap::new();
    let mut by_type: BTreeMap<&str, Vec<(usize, &Column, bool, &str)>> = BTreeMap::new();
    for (at, change) in changes {
        let told = told.entry(*at).or_default();
        for column in &table.columns {
            let then = change.was(&column.name).map(|column| i64::from(column.type_oid));
            let new = change.new.as_ref().and_then(|_| change.cell(&column.name));
            for (cell, is_new) in [(new, true), (change.before(&column.name), false)] {
                let json = match cell {
                    None => continue,
                    // Of another type by now, so not what that one looks like.
                    Some(Cell::Text(text)) if Some(column.type_oid) != then => {
                        json!(text).to_string()
                    }
                    Some(Cell::Text(text)) => match written(&column.written_as, text) {
                        Some(json) => json,
                        None => {
                            let of_type = by_type.entry(&column.written_as).or_default();
                            of_type.push((*at, column, is_new, text));
                            continue;
                        }
                    },
                    Some(_) => "null".into(),
                };
                let row = if is_new { &mut told.new } else { &mut told.old };
                row.insert(column.name.clone(), json);
            }
        }
    }
    for (kind, values) in by_type {
        let texts: Vec<_> = values.iter().map(|(.., text)| *text).collect();
        let sql = format!(
            "select to_jsonb(text::{kind})::text from unnest($1::text[]) with ordinality as given (text, place)
             order by place"
        );
        let query = sqlx::query_scalar(AssertSqlSafe(sql)).bind(&texts).fetch_all(&mut *db);
        let json = refused(within(ASKING, query).await)?;
        // Such as a type in a schema that is not for the server's role.
        let json: Vec<Option<String>> = json.unwrap_or_else(|error| {
            tracing::debug!(%error, kind, "told as text");
            texts.iter().map(|text| Some(json!(text).to_string())).collect()
        });
        for ((at, column, is_new, _), json) in values.iter().zip(json) {
            let told = told.entry(*at).or_default();
            let row = if *is_new { &mut told.new } else { &mut told.old };
            row.insert(column.name.clone(), json.unwrap_or_else(|| "null".into()));
        }
    }
    Ok(told)
}

fn object(fields: impl Iterator<Item = (String, String)>) -> String {
    let fields: Vec<_> = fields.map(|(name, value)| format!("{}:{value}", json!(name))).collect();
    format!("{{{}}}", fields.join(","))
}

/// What a client is told of a change: the columns, the record, and what that was before.
fn body(
    change: &Change,
    committed: Option<String>,
    [columns, record, old_record]: [String; 3],
    error: Option<&str>,
) -> String {
    let Change { relation, event, .. } = change;
    let fields = [
        ("schema", Some(json!(relation.schema).to_string())),
        ("table", Some(json!(relation.table).to_string())),
        ("type", Some(json!(event.name()).to_string())),
        ("commit_timestamp", Some(json!(committed).to_string())),
        ("columns", Some(columns)),
        ("record", (*event != Event::Delete).then_some(record)),
        ("old_record", (*event != Event::Insert).then_some(old_record)),
        ("errors", Some(json!(error.map(|error| [error])).to_string())),
    ];
    object(fields.into_iter().filter_map(|(name, value)| Some((name.to_owned(), value?))))
}

/// What everybody of a role who selects the same columns is told.
fn message(
    table: &Table,
    (change, told): (&Change, &Told),
    role: &String,
    select: Option<&Vec<String>>,
    max_size: usize,
) -> String {
    let selected = |column: &&Column| {
        change.was(&column.name).is_some()
            && column.readable_by.contains(role)
            && (column.is_key || select.is_none_or(|names| names.contains(&column.name)))
    };
    let columns: Vec<_> = table.columns.iter().filter(selected).collect();
    let only_keys = change.event == Event::Delete && table.has_policies;
    let fields = |row: &BTreeMap<String, String>, only_keys: bool, longest: usize| {
        let columns = columns.iter().filter(|column| column.is_key || !only_keys);
        let fields = columns
            .filter_map(|column| Some((column.name.clone(), row.get(&column.name)?.clone())));
        object(fields.filter(|(_, value)| value.len() <= longest))
    };
    let whole =
        |longest| (fields(&told.new, false, longest), fields(&told.old, only_keys, longest));
    let (mut record, mut old_record) = whole(usize::MAX);
    let is_long = record.len() + old_record.len() > max_size;
    if is_long {
        (record, old_record) = whole(SHORT);
    }
    let names = columns.iter().map(|column| json!({ "name": column.name, "type": column.typname }));
    // From the first moment of 2000, which is where PostgreSQL begins.
    let committed = chrono::DateTime::from_timestamp_micros(change.committed + 946_684_800_000_000);
    let committed = committed.map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let columns = json!(names.collect::<Vec<_>>()).to_string();
    let error = is_long.then_some("Error 413: Payload Too Large");
    body(change, committed, [columns, record, old_record], error)
}

/// Finds out who may be told of the changes to a table; none when it is gone. Texts over `longest` bytes are not matched.
async fn find(
    db: &mut PgConnection,
    oid: u32,
    changes: &[(usize, &Change)],
    watchers: &[Arc<Watcher>],
    askers: &[Arc<Asker>],
    longest: usize,
) -> Result<Option<Findings>, Error> {
    let relation = &changes[0].1.relation;
    // The same for every change of a kind.
    let mut interested: HashMap<Event, Vec<Interest>> = HashMap::new();
    for (_, change) in changes {
        interested.entry(change.event).or_insert_with(|| {
            let watches = watchers.iter().enumerate();
            let watches = watches.flat_map(|(w, one)| (0..one.watches.len()).map(move |n| (w, n)));
            let covers = |(w, n): &Interest| {
                let watch = &watchers[*w].watches[*n].1;
                watch.covers(change.event, &relation.schema, &relation.table)
            };
            watches.filter(covers).collect()
        });
    }
    let roles = interested.values().flatten().map(|(w, _)| askers[*w].caller.role.as_str());
    let roles: Vec<_> = roles.collect::<BTreeSet<_>>().into_iter().collect();
    let Some(table) = Table::read(db, oid, &roles).await? else { return Ok(None) };

    let mut wanted: HashMap<&Filter, BTreeSet<usize>> = HashMap::new();
    for (w, n) in interested.values().flatten() {
        for one in &watchers[*w].watches[*n].1.filters {
            wanted.entry(one).or_default().insert(*w);
        }
    }
    let (patterns, others): (Vec<_>, Vec<_>) = wanted.into_iter().partition(|(one, _)| {
        let column = table.column(&one.column);
        one.is_pattern() && column.is_some_and(|column| TEXTS.contains(&column.typname.as_str()))
    });
    let others = others.into_iter().map(|(one, _)| one).collect();
    let mut held = filter(db, &table, changes, others).await?;
    let (matched, to_blame) = match_patterns(&table, changes, patterns, watchers, longest).await;
    held.extend(matched.into_iter().map(|(one, held)| (one, Some(held))));
    for (w, column) in to_blame {
        watchers[w].fail(&format!("The filter on {column} takes too long to match"));
    }

    // Who would be told of what, if no policy forbids it, and what the policies are to be asked.
    let mut heard_by: HashMap<usize, Vec<Interest>> = HashMap::new();
    let mut doubtful = vec![];
    let mut questions: HashMap<&str, (&Asker, Which)> = HashMap::new();
    for (at, change) in changes {
        let is_deleted = change.event == Event::Delete;
        for (w, n) in &interested[&change.event] {
            let Asker { caller, key } = &*askers[*w];
            let is_refused = !is_deleted && table.refusal(&caller.role).is_some();
            // None when it is not known.
            let holds = |one: &Filter| {
                let column = table.column(&one.column);
                let is_readable = column.is_some_and(|one| one.readable_by.contains(&caller.role));
                let held = held.get(one).and_then(Option::as_ref).filter(|_| is_readable);
                let is_unknown = held.is_some_and(|held| held.unknown.contains(at));
                (!is_unknown).then(|| held.is_some_and(|held| held.holds.contains(at)))
            };
            let filters = watchers[*w].watches[*n].1.filters.iter().filter(|_| !is_refused);
            let filters: Vec<_> = filters.map(holds).collect();
            if filters.contains(&Some(false)) {
                continue;
            }
            if filters.contains(&None) {
                doubtful.push((*at, *w));
            } else {
                heard_by.entry(*at).or_default().push((*w, *n));
            }
            if table.has_policies && !is_deleted && !is_refused {
                questions.entry(key).or_insert_with(|| (&askers[*w], Which::new())).1.insert(*at);
            }
        }
    }
    for (w, n) in interested.values().flatten() {
        let filters = &watchers[*w].watches[*n].1.filters;
        if let Some(one) = filters.iter().find(|one| held.get(one).is_none_or(Option::is_none)) {
            watchers[*w].fail(&format!("The filter on {} does not work any more", one.column));
        }
    }
    let questions: Vec<_> = questions.into_values().collect();
    let mut seen: HashMap<&str, (&Which, Option<Which>)> = HashMap::new();
    if !questions.is_empty() {
        let answers = allowed(db, &table, changes, &questions).await?;
        let answers = questions.iter().zip(answers);
        seen.extend(answers.map(|((asker, which), seen)| (asker.key.as_str(), (which, seen))));
    }
    // An error when that could not be asked, with the first change of which it was to be.
    let sees = |w: usize, at: usize| match seen.get(askers[w].key.as_str()) {
        Some((asked, None)) if asked.contains(&at) => Err(*asked.first().unwrap_or(&at)),
        Some((asked, Some(seen))) => Ok(!asked.contains(&at) || seen.contains(&at)),
        _ => Ok(true),
    };
    // By watcher, the first change it cannot be told of; that is said once for all of them.
    let mut first_missed: HashMap<usize, usize> = HashMap::new();
    let mut miss = |w: usize, at: usize| {
        let first = first_missed.entry(w).or_insert(at);
        *first = at.min(*first);
    };
    for (at, interests) in &mut heard_by {
        interests.retain(|(w, _)| {
            let sees = sees(*w, *at);
            sees.inspect_err(|first| miss(*w, *first)).unwrap_or_default()
        });
    }
    // Only whoever may see it is told of a change that might have been for them.
    for (at, w) in doubtful {
        if sees(w, at) != Ok(false) {
            miss(w, at);
        }
    }
    let mut missed: HashMap<usize, BTreeSet<usize>> = HashMap::new();
    for (w, at) in first_missed {
        missed.entry(at).or_default().insert(w);
    }
    let told = write(db, &table, changes).await?;
    Ok(Some(Findings { table, told, heard_by, missed }))
}

/// A watcher, and which of its watches.
type Interest = (usize, usize);

/// What there is to tell of a table's changes, and to whom.
struct Findings {
    table: Table,
    told: HashMap<usize, Told>,
    /// By change.
    heard_by: HashMap<usize, Vec<Interest>>,
    /// Who cannot be told of some, by the first of them.
    missed: HashMap<usize, BTreeSet<usize>>,
}

impl Changes {
    /// For as long as the connection holds.
    pub async fn tell(&self, telling: &mut PgConnection, backlog: &Backlog) -> Result<(), Error> {
        let mut told = Ok(());
        while told.is_ok() {
            backlog.some().await;
            told = self.tell_next(telling, backlog).await;
        }
        told
    }

    async fn tell_next(&self, telling: &mut PgConnection, backlog: &Backlog) -> Result<(), Error> {
        let now = sqlx::query_scalar("select pg_current_snapshot()::text");
        let now: String = within(PATIENCE, now.fetch_one(&mut *telling)).await?;
        let now = Snapshot::read(&now);
        let page = backlog.take(|id| now.as_ref().is_some_and(|now| now.holds_short(id)));
        // Others are about to see it.
        sleep(if page.is_empty() { MOMENT } else { Duration::ZERO }).await;
        self.tell_page(telling, &page).await?;
        self.hub.settle().await;
        Ok(())
    }

    async fn tell_page(&self, db: &mut PgConnection, page: &[Change]) -> Result<(), Error> {
        let watchers = self.all();
        let askers: Vec<_> = watchers.iter().map(|watcher| watcher.asker()).collect();
        let mut tables: BTreeMap<u32, Vec<(usize, &Change)>> = BTreeMap::new();
        for (at, change) in page.iter().enumerate().filter(|(_, change)| !change.is_left_out()) {
            tables.entry(change.relation.oid).or_default().push((at, change));
        }
        let mut findings = HashMap::new();
        for (oid, changes) in tables {
            findings.insert(
                oid,
                find(db, oid, &changes, &watchers, &askers, self.max_message_size).await?,
            );
        }
        for (at, change) in page.iter().enumerate() {
            let findings = findings.get(&change.relation.oid).and_then(Option::as_ref);
            if change.is_left_out() {
                let Relation { schema, table, .. } = &*change.relation;
                let why = "a row too long, or a transaction with too many";
                tracing::error!("left out changes to {schema}.{table}: {why}");
                let covers = |(_, watch): &(u32, Watch)| watch.covers(change.event, schema, table);
                watchers
                    .iter()
                    .filter(|one| one.watches.iter().any(covers))
                    .for_each(|one| one.miss());
            } else if let Some(findings) = findings {
                let missed = findings.missed.get(&at).into_iter().flatten();
                missed.for_each(|w| watchers[*w].miss());
                self.send(page, at, findings, &watchers, &askers);
            }
        }
        Ok(())
    }

    /// Tells everybody concerned of one change.
    fn send(
        &self,
        page: &[Change],
        at: usize,
        findings: &Findings,
        watchers: &[Arc<Watcher>],
        askers: &[Arc<Asker>],
    ) {
        let (change, table) = (&page[at], &findings.table);
        // By watcher and by what it selects, the ids of its watches.
        let mut ids: BTreeMap<(usize, Option<&Vec<String>>), Vec<u32>> = BTreeMap::new();
        for (w, n) in findings.heard_by.get(&at).into_iter().flatten() {
            let (id, watch) = &watchers[*w].watches[*n];
            ids.entry((*w, watch.select.as_ref())).or_default().push(*id);
        }
        // Written once for those who get the same, unless there are too many kinds of it.
        let (mut bodies, mut messages, mut bytes) = (HashMap::new(), HashMap::new(), 0);
        ids.retain(|(w, _), _| !watchers[*w].outbox.over.is_cancelled());
        for ((w, select), ids) in ids {
            let Watcher { topic, old, outbox, .. } = &*watchers[w];
            let role = &askers[w].caller.role;
            let body = bodies.entry((role, select)).or_insert_with(|| {
                let refused = change.event != Event::Delete;
                let json = match table.refusal(role).filter(|_| refused) {
                    Some(error) => {
                        body(change, None, ["[]", "{}", "{}"].map(str::to_owned), Some(error))
                    }
                    None => message(
                        table,
                        (change, &findings.told[&at]),
                        role,
                        select,
                        self.max_message_size,
                    ),
                };
                bytes += json.len();
                json
            });
            let protocol = outbox.protocol;
            let message = messages.entry((protocol, topic, *old, ids, role, select));
            let message = message.or_insert_with_key(|(_, _, _, ids, ..)| {
                let message = if *old {
                    protocol.message("null", "null", topic, change.event.name(), body)
                } else {
                    let payload = format!(r#"{{"ids":{},"data":{body}}}"#, json!(ids));
                    protocol.message("null", "null", topic, "postgres_changes", &payload)
                };
                bytes += message.len();
                message
            });
            outbox.put(Queued { message: message.clone(), source: None });
            if bytes > self.max_message_size * KINDS {
                bodies.clear();
                messages.clear();
                bytes = 0;
            }
        }
    }
}
