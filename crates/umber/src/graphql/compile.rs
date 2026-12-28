//! Turns what a request selects into SQL that answers with the JSON it wants.
//!
//! Identifiers come from the catalog and values are bound, as text that PostgreSQL casts to the column's type. What is
//! left of the request in the text are response keys, which GraphQL's grammar keeps to letters, digits and `_`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::Refusal;
use super::catalog::{Column, Kind, Table};
use super::document::{Asked, Budget, Document, Given, Set, key};
use super::introspect::Introspection;
use super::schema::{Field, Input, Named, Schema, Source, Type};

/// A value to bind.
pub enum Param {
    Text(Option<String>),
    List(Vec<Option<String>>),
}

/// How a field of an answer comes about.
pub enum Answer {
    /// In JSON.
    Ready(String),
    /// A place in what the query returns.
    Row(usize),
}

/// All entry points of a query, which one statement answers.
#[derive(Default)]
pub struct Query {
    pub fields: Vec<(String, Answer)>,
    /// Expressions of type `jsonb`.
    pub columns: Vec<String>,
    pub params: Vec<Param>,
    /// What cannot be answered does not keep the rest from it.
    pub refusals: Vec<Refusal>,
}

/// One entry point of a mutation.
pub struct Change {
    pub key: String,
    pub work: Work,
}

pub enum Work {
    /// In JSON.
    Ready(String),
    /// The start of a statement, up to its `answer`: what to say, and how many rows changed.
    Statement { sql: String, params: Vec<Param>, at_most: Option<AtMost> },
}

pub struct AtMost {
    pub rows: i64,
    pub refusal: &'static str,
}

/// As many as PostgreSQL's protocol can count.
const MAX_PARAMS: usize = 65_535;
/// As many arguments as `jsonb_build_object` takes.
const PAIRS: usize = 50;

pub fn query<'d>(
    schema: &Schema,
    document: &Document<'d>,
    set: &'d Set<'d>,
) -> Result<Query, Refusal> {
    let mut query = Query::default();
    let mut compiler = Compiler { schema, document, params: vec![], blocks: 0, writes: false };
    let mut introspection = None;
    let introspectable = schema.catalog.is_introspectable();
    for asked in document.select(&[set], "Query")? {
        let bound = compiler.params.len();
        let answer = match asked.name {
            "__typename" => Ok(Answer::Ready("\"Query\"".into())),
            "__schema" | "__type" if introspectable => introspection
                .get_or_insert_with(|| Introspection::new(schema, document))
                .answer(&asked)
                .map(Answer::Ready),
            name => match schema.query.iter().find(|field| field.name == name) {
                Some(field) => compiler.entry(field, &asked).map(|sql| {
                    query.columns.push(sql);
                    Answer::Row(query.columns.len() - 1)
                }),
                None => Err(Refusal::unknown_field(name, "Query")),
            },
        };
        match answer {
            Ok(answer) => {
                query.fields.push((key(&asked).into(), answer));
            }
            Err(refusal) => {
                // Names what the request did, and is part of the answer.
                document.budget.spend(refusal.0.len() * Budget::SQL)?;
                compiler.params.truncate(bound);
                query.refusals.push(refusal);
            }
        }
    }
    query.params = compiler.params;
    Ok(query)
}

pub fn mutation<'d>(
    schema: &Schema,
    document: &Document<'d>,
    selected: Vec<Asked<'d>>,
) -> Result<Vec<Change>, Refusal> {
    let mut changes = vec![];
    let mut blocks = 0;
    for asked in selected {
        let work = if asked.name == "__typename" {
            Work::Ready("\"Mutation\"".into())
        } else {
            let field = schema.mutation.iter().find(|field| field.name == asked.name);
            let field = field.ok_or_else(|| Refusal::unknown_field(asked.name, "Mutation"))?;
            let mut compiler = Compiler { schema, document, params: vec![], blocks, writes: true };
            let (sql, at_most) = compiler.change(field, &asked)?;
            blocks = compiler.blocks;
            Work::Statement { sql, params: compiler.params, at_most }
        };
        changes.push(Change { key: key(&asked).into(), work });
    }
    Ok(changes)
}

struct Compiler<'a, 'd> {
    schema: &'a Schema,
    document: &'a Document<'d>,
    params: Vec<Param>,
    /// How many tables and functions are read so far, each under a name of its own.
    blocks: usize,
    /// Whether what it calls is there to be called, and not only for what it returns.
    writes: bool,
}

/// Where the rows of a collection come from.
struct Rows<'s> {
    table: usize,
    /// A function's call, when not from the table itself.
    call: Option<String>,
    /// The foreign key that leads here, whether from its other end, and the name of the row it comes from.
    link: Option<(usize, bool, &'s str)>,
}

struct Order<'a> {
    column: &'a Column,
    ascending: bool,
    nulls_first: bool,
}

/// `having` in the order's direction, or the other way round.
fn order_by(orders: &[Order], row: &str, reversed: bool) -> String {
    let orders = orders.iter().map(|order| {
        let direction = if order.ascending != reversed { "asc" } else { "desc" };
        let nulls = if order.nulls_first != reversed { "first" } else { "last" };
        format!("{row}.{} {direction} nulls {nulls}", ident(&order.column.name))
    });
    orders.collect::<Vec<_>>().join(", ")
}

impl<'a, 'd> Compiler<'a, 'd> {
    fn block(&mut self) -> Result<String, Refusal> {
        self.blocks += 1;
        self.document.budget.spend(Budget::LOOKUP)?;
        Ok(format!("b{}", self.blocks))
    }

    /// Binds `given`, and says it as a value of `sql_type`.
    fn bind(&mut self, given: &Given, sql_type: &str) -> Result<String, Refusal> {
        if self.params.len() == MAX_PARAMS {
            return Err(Refusal::new(format!("The request holds more than {MAX_PARAMS} values")));
        }
        let text = |given: &Given| match given {
            Given::Text(text) => Ok(Some(text.clone())),
            Given::Bool(value) => Ok(Some(value.to_string())),
            Given::Int(value) => Ok(Some(value.to_string())),
            Given::Float(value) => Ok(Some(json!(value).to_string())),
            Given::Absent | Given::Null => Ok(None),
            Given::List(_) => Err(Refusal::new("Unexpected array in input value array")),
            Given::Object(_) => Err(Refusal::new("Unexpected object in input value")),
        };
        self.params.push(match given {
            Given::List(items) => {
                Param::List(items.iter().map(text).collect::<Result<_, Refusal>>()?)
            }
            given => Param::Text(text(given)?),
        });
        // A list's own type is that of a list of text, which only casts to lists.
        self.document.budget.sql(format!("${}::{sql_type}", self.params.len()))
    }

    fn check_arguments(&self, field: &Field, asked: &Asked<'d>) -> Result<(), Refusal> {
        let known = |name: &str| field.arguments.iter().any(|input| input.name == name);
        let extra = asked.arguments.iter().map(|(name, _)| *name).filter(|name| !known(name));
        let extra: Vec<_> = extra.collect();
        match extra.is_empty() {
            true => Ok(()),
            false => Err(Refusal::new(format!("Input contains extra keys {extra:?}"))),
        }
    }

    fn argument(&self, field: &Field, asked: &Asked<'d>, name: &str) -> Result<Given, Refusal> {
        let input = field.arguments.iter().find(|input| input.name == name);
        let type_ = &input.expect("the schema gave the field this argument").type_;
        self.document.argument(self.schema, asked, name, type_)
    }

    /// An entry point of a query, as an expression.
    fn entry(&mut self, field: &Field, asked: &Asked<'d>) -> Result<String, Refusal> {
        if let Source::Function(at) = field.source {
            return self.call(at, field, asked);
        }
        match field.type_.named() {
            Named::Connection(table) => {
                self.connection(field, asked, Rows { table, call: None, link: None })
            }
            Named::NodeInterface => {
                self.check_arguments(field, asked)?;
                let id = NodeId::read(self.document, &self.argument(field, asked, "nodeId")?)?;
                let mut tables = self.schema.types().into_iter().filter_map(|named| match named {
                    Named::Node(table) => Some(table),
                    _ => None,
                });
                let table = tables.find(|table| id.is_of(self.schema.table(*table)));
                let table = table.ok_or_else(|| {
                    Refusal::new(
                        "Collection referenced by nodeId did not match any known collection",
                    )
                })?;
                let row = self.block()?;
                let found = self.is_node(&id, table, &row)?;
                self.record(table, asked, &row, &found)
            }
            named => {
                let table = named.table().expect("it is a table's record by its key");
                let mut values = vec![];
                let mut missing = vec![];
                for input in &field.arguments {
                    let column = self.column(table, input.source);
                    match asked.arguments.iter().find(|(name, _)| *name == input.name) {
                        Some((_, value)) => values.push((column, self.document.value(value)?)),
                        None => missing.push(column.name.as_str()),
                    }
                }
                if !missing.is_empty() {
                    let missing = missing.join(", ");
                    return Err(Refusal::new(format!("Missing primary key column(s): {missing}")));
                }
                let row = self.block()?;
                let mut found = vec![];
                for (column, value) in values {
                    if value == Given::Absent {
                        // As pg_graphql puts it.
                        let message = "Encountered `Absent` value while transforming between GraphQL intermediate object notation and JSON";
                        return Err(Refusal::new(message));
                    }
                    let value = self.bind(&value, &column.sql_type)?;
                    found.push(format!("{row}.{} = {value}", ident(&column.name)));
                }
                self.record(table, asked, &row, &found.join(" and "))
            }
        }
    }

    /// The column that something the schema made of one stands for.
    fn column(&self, table: usize, source: Source) -> &'a Column {
        let Source::Column(at) = source else { unreachable!("it is no column") };
        &self.schema.table(table).columns[at]
    }

    /// The one record of `table` for which `found` holds.
    fn record(
        &mut self,
        table: usize,
        asked: &Asked<'d>,
        row: &str,
        found: &str,
    ) -> Result<String, Refusal> {
        let node = self.node(table, asked, row)?;
        let from = name_of(self.schema.table(table));
        Ok(format!("(select {node} from {from} {row} where {found})"))
    }

    /// A function that is an entry point.
    fn call(&mut self, at: usize, field: &Field, asked: &Asked<'d>) -> Result<String, Refusal> {
        self.check_arguments(field, asked)?;
        let function = self.schema.function(at);
        let mut given = vec![];
        for argument in &function.arguments {
            let sql_name = argument.name.as_deref().unwrap_or_default();
            let name = self.schema.argument_name(function, sql_name);
            let value = self.argument(field, asked, &name)?;
            if value != Given::Absent {
                // In a cast `character` alone is a single one.
                let sql_type =
                    if argument.sql_type == "character" { "text" } else { &argument.sql_type };
                let value = self.bind(&value, sql_type)?;
                given.push(format!("{} => {value}", ident(sql_name)));
            }
        }
        let call =
            format!("{}.{}({})", ident(&function.schema), ident(&function.name), given.join(", "));
        match (&field.type_, field.type_.named()) {
            (Type::Named(_), Named::Node(table)) => {
                let row = self.block()?;
                let node = self.node(table, asked, &row)?;
                Ok(format!("(select {node} from {call} {row} where not ({row}.* is null))"))
            }
            (Type::Named(_), Named::Connection(table)) => {
                self.connection(field, asked, Rows { table, call: Some(call), link: None })
            }
            _ => Ok(format!("to_jsonb({call}{})", self.spoken(function.returns))),
        }
    }

    /// How a value of a type is said in JSON, where that is not as PostgreSQL would.
    fn spoken(&self, oid: u32) -> &'static str {
        let base = self.schema.catalog.type_at(oid);
        match base.map(|base| (base.schema.as_str(), base.name.as_str())) {
            Some(("pg_catalog", "int8" | "numeric")) => "::text",
            Some(("pg_catalog", "json" | "jsonb")) => " #>> '{}'",
            Some(("pg_catalog", "_int8" | "_numeric" | "_json" | "_jsonb")) => "::text[]",
            _ => "",
        }
    }

    /// The object for one row of `table`.
    fn node(&mut self, table: usize, asked: &Asked<'d>, row: &str) -> Result<String, Refusal> {
        let schema = self.schema;
        let name = schema.name(Named::Node(table));
        let fields = self.document.fields(schema, Named::Node(table));
        let mut pairs = vec![];
        for asked in self.document.select(&asked.selected, &name)? {
            let value = if asked.name == "__typename" {
                literal(&name)
            } else {
                // Of two with one name, the later is the one there is.
                let field = fields.iter().rfind(|field| field.name == asked.name);
                let field = field.ok_or_else(|| {
                    Refusal::new(format!("Unknown field '{}' on type '{name}'", asked.name))
                })?;
                self.value(table, field, &asked, row)?
            };
            pairs.push((key(&asked), self.document.budget.sql(value)?));
        }
        Ok(object(&pairs))
    }

    fn value(
        &mut self,
        table: usize,
        field: &Field,
        asked: &Asked<'d>,
        row: &str,
    ) -> Result<String, Refusal> {
        let schema = self.schema;
        let here = schema.table(table);
        match field.source {
            Source::Column(at) => {
                let column = &here.columns[at];
                let value = format!("{row}.{}", ident(&column.name));
                let base = schema.catalog.type_at(column.type_oid);
                let mappings = base.filter(|base| base.kind == Kind::Enum);
                let mappings = mappings.map(|base| &base.settings.mappings);
                Ok(match mappings.filter(|mappings| !mappings.is_empty()) {
                    Some(mappings) => {
                        let cases = mappings.iter().map(|(label, name)| {
                            format!("when {value} = {} then {}", literal(label), literal(name))
                        });
                        let cases = cases.collect::<Vec<_>>().join(" ");
                        format!("case {cases} else {value}::text end")
                    }
                    None => format!("{value}{}", self.spoken(column.type_oid)),
                })
            }
            // Nothing else about a node is just there.
            Source::NodeId | Source::Shape => {
                let key = here.primary_key().map(|column| format!("{row}.{}", ident(&column.name)));
                let parts = [literal(&here.schema), literal(&here.name)].into_iter().chain(key);
                Ok(encoded(&parts.collect::<Vec<_>>().join(", ")))
            }
            Source::Function(at) => {
                let function = schema.function(at);
                let name = format!("{}.{}", ident(&function.schema), ident(&function.name));
                // Also where the row comes from a statement's own rows rather than from the table.
                // `.*` is the row, also when a column has the alias's name.
                let call = format!("{name}(({row}.*)::{})", name_of(here));
                match (&field.type_, field.type_.named()) {
                    (Type::Named(_), Named::Node(table)) => {
                        self.check_arguments(field, asked)?;
                        let inner = self.block()?;
                        let node = self.node(table, asked, &inner)?;
                        Ok(format!(
                            "(select {node} from {call} {inner} where not ({inner}.* is null))"
                        ))
                    }
                    (Type::Named(_), Named::Connection(table)) => {
                        self.connection(field, asked, Rows { table, call: Some(call), link: None })
                    }
                    _ => Ok(format!("{call}{}", self.spoken(function.returns))),
                }
            }
            Source::Reference(at, inbound) => {
                let there = field.type_.named();
                let table = there.table().expect("a key leads to a table");
                if there == Named::Connection(table) {
                    let rows = Rows { table, call: None, link: Some((at, inbound, row)) };
                    return self.connection(field, asked, rows);
                }
                self.check_arguments(field, asked)?;
                let inner = self.block()?;
                let found = self.linked(at, inbound, row, &inner);
                self.record(table, asked, &inner, &found)
            }
        }
    }

    /// That `there` is at the other end of a foreign key from `here`.
    fn linked(&self, at: usize, inbound: bool, here: &str, there: &str) -> String {
        let link = self.schema.key(at);
        let (own, other) = match inbound {
            false => (&link.from_columns, &link.to_columns),
            true => (&link.to_columns, &link.from_columns),
        };
        let pairs = own.iter().zip(other);
        let pairs =
            pairs.map(|(own, other)| format!("{there}.{} = {here}.{}", ident(other), ident(own)));
        pairs.collect::<Vec<_>>().join(" and ")
    }

    // Collections

    /// Where a page ends: what its last row was ordered by.
    fn cursor(&self, given: &Given) -> Result<Option<Vec<Given>>, Refusal> {
        let Given::Text(text) = given else { return Ok(None) };
        let wrong = |n: u8| Refusal::new(format!("Failed to decode cursor, error {n}"));
        let value = decoded(self.document, text, wrong)?;
        let values = value.as_array().ok_or_else(|| wrong(4))?;
        values.iter().map(|value| self.document.given(value)).collect::<Result<_, _>>().map(Some)
    }

    fn count_argument(
        &self,
        field: &Field,
        asked: &Asked<'d>,
        name: &str,
    ) -> Result<Option<u64>, Refusal> {
        match self.argument(field, asked, name)? {
            Given::Int(count) => {
                let count = u64::try_from(count);
                let message = format!("`{name}` must be an unsigned integer");
                count.map(Some).map_err(|_| Refusal::new(message))
            }
            _ => Ok(None),
        }
    }

    /// A page of rows, with what surrounds it.
    fn connection(
        &mut self,
        field: &Field,
        asked: &Asked<'d>,
        rows: Rows,
    ) -> Result<String, Refusal> {
        self.check_arguments(field, asked)?;
        let first = self.count_argument(field, asked, "first")?;
        let last = self.count_argument(field, asked, "last")?;
        let offset = self.count_argument(field, asked, "offset")?;
        let before = self.cursor(&self.argument(field, asked, "before")?)?;
        let after = self.cursor(&self.argument(field, asked, "after")?)?;
        let conflict = if first.is_some() && last.is_some() {
            Some("only one of \"first\" and \"last\" may be provided")
        } else if before.is_some() && after.is_some() {
            Some("only one of \"before\" and \"after\" may be provided")
        } else if first.is_some() && before.is_some() {
            Some("\"first\" may only be used with \"after\"")
        } else if last.is_some() && after.is_some() {
            Some("\"last\" may only be used with \"before\"")
        } else if offset.is_some() && (last.is_some() || before.is_some()) {
            Some("\"offset\" may only be used with \"first\" and \"after\"")
        } else {
            None
        };
        if let Some(conflict) = conflict {
            return Err(Refusal::new(conflict));
        }

        let row = self.block()?;
        let table = self.schema.table(rows.table);
        let filter = self.argument(field, asked, "filter")?;
        let mut conditions = self.conditions(rows.table, &filter, &row)?;
        if let Some((at, inbound, here)) = rows.link {
            conditions.push(self.linked(at, inbound, here, &row));
        }
        let orders = self.orders(rows.table, &self.argument(field, asked, "orderBy")?);
        let backwards = last.is_some() || before.is_some();
        let page = match before.or(after) {
            Some(cursor) => self.beyond(&orders, &cursor, &row, backwards)?,
            None => "true".into(),
        };
        let max = self.schema.max_rows(rows.table);
        let limit = first.or(last).unwrap_or(max).min(max);

        // A function is called once, however many questions there are about its rows.
        let own = format!("s_{row}");
        let (prelude, from) = match &rows.call {
            Some(call) => {
                let prelude = format!("with {own} as materialized (select * from {call}) ");
                (prelude, format!("{own} {row}"))
            }
            None => (String::new(), format!("{} {row}", name_of(table))),
        };
        let matching = match conditions.is_empty() {
            true => "true".into(),
            false => conditions.join(" and "),
        };

        let keys: Vec<_> =
            table.primary_key().map(|column| format!("{row}.{}", ident(&column.name))).collect();
        // What each row on the page has to answer with: its keys, then what is asked for.
        let mut columns: Vec<_> =
            keys.iter().enumerate().map(|(at, key)| format!("{key} as k{at}")).collect();
        // A function may return what the role could not have read.
        let cursor = table.is_identified().then(|| {
            let values =
                orders.iter().map(|order| format!("to_jsonb({row}.{})", ident(&order.column.name)));
            encoded(&values.collect::<Vec<_>>().join(", "))
        });
        columns.push(format!("{} as cursor", cursor.as_deref().unwrap_or("null")));
        let paged = format!("p_{row}");
        let forwards = if backwards { "i desc" } else { "i" };
        let backwards_too = if backwards { "i" } else { "i desc" };

        let name = self.schema.name(Named::Connection(rows.table));
        let known = self.document.fields(self.schema, Named::Connection(rows.table));
        let mut pairs = vec![];
        for asked in self.document.select(&asked.selected, &name)? {
            let is_known = known.iter().any(|field| field.name == asked.name);
            let value = match asked.name {
                "__typename" => literal(&name),
                "edges" => {
                    let edge = self.edge(rows.table, &asked, &row, cursor.as_deref())?;
                    let at = columns.len();
                    columns.push(format!("{edge} as e{at}"));
                    format!(
                        "(select coalesce(jsonb_agg(e{at} order by {forwards}) filter (where k0 is not null), '[]') from {paged})"
                    )
                }
                "pageInfo" => {
                    let there = format!("exists (select from {paged})");
                    // Whether the very first row in this direction is not on the page.
                    let behind = {
                        let same = (0..keys.len()).map(|at| format!("p.k{at} = f.k{at}"));
                        let same = same.collect::<Vec<_>>().join(" and ");
                        let keys = columns[..keys.len()].join(", ");
                        let order = order_by(&orders, &row, backwards);
                        format!(
                            "{there} and coalesce((select not exists (select from {paged} p where {same}) from (select {keys} from {from} where {matching} order by {order} limit 1) f), false)"
                        )
                    };
                    let skipped = offset.unwrap_or(0).saturating_add(limit).min(i64::MAX as u64);
                    let ahead = format!(
                        "exists (select from {from} where {matching} and {page} offset {skipped} limit 1)"
                    );
                    let (previous, next) =
                        if backwards { (ahead, behind) } else { (behind, ahead) };
                    self.page_info(&asked, |field| {
                        Ok(match field {
                            "startCursor" | "endCursor" if cursor.is_none() => {
                                return Err(unidentified());
                            }
                            "startCursor" => {
                                format!("(select cursor from {paged} order by {forwards} limit 1)")
                            }
                            "endCursor" => format!(
                                "(select cursor from {paged} order by {backwards_too} limit 1)"
                            ),
                            "hasNextPage" => format!("({next})"),
                            "hasPreviousPage" => format!("({previous})"),
                            _ => return Err(Refusal::new("unknown field in pageInfo")),
                        })
                    })?
                }
                "totalCount" if is_known => {
                    format!("(select count(*) from {from} where {matching})")
                }
                "aggregate" if is_known => {
                    let sums = self.aggregates(rows.table, &asked, &row)?;
                    // One row, also when nothing in it adds anything up.
                    format!("(select {sums} from {from} where {matching} having true)")
                }
                "aggregate" => {
                    let message = "enable the aggregate directive to use aggregates";
                    return Err(Refusal::new(message));
                }
                _ => return Err(Refusal::new("unknown field in connection")),
            };
            pairs.push((key(&asked), self.document.budget.sql(value)?));
        }

        let order = order_by(&orders, &row, backwards);
        let columns = columns.join(", ");
        let offset = offset.unwrap_or(0).min(i64::MAX as u64);
        let and = if prelude.is_empty() { "with " } else { ", " };
        // PostgreSQL calls no function whose rows nobody looks at.
        let called = match self.writes && rows.call.is_some() {
            true => format!(" where (select count(*) from {own}) >= 0"),
            false => String::new(),
        };
        Ok(format!(
            "({prelude}{and}{paged} as materialized (select *, row_number() over () as i from (select {columns} from {from} where {matching} and {page} order by {order} limit {limit} offset {offset}) {row}) select {}{called})",
            object(&pairs)
        ))
    }

    fn edge(
        &mut self,
        table: usize,
        asked: &Asked<'d>,
        row: &str,
        cursor: Option<&str>,
    ) -> Result<String, Refusal> {
        let name = self.schema.name(Named::Edge(table));
        let mut pairs = vec![];
        for asked in self.document.select(&asked.selected, &name)? {
            let value = match asked.name {
                "__typename" => literal(&name),
                "cursor" => cursor.ok_or_else(unidentified)?.to_owned(),
                "node" => {
                    if let Some((extra, _)) = asked.arguments.first() {
                        return Err(Refusal::new(format!(
                            "Input contains extra keys {:?}",
                            [extra]
                        )));
                    }
                    self.node(table, &asked, row)?
                }
                _ => return Err(Refusal::new("unknown field in edge")),
            };
            pairs.push((key(&asked), self.document.budget.sql(value)?));
        }
        Ok(object(&pairs))
    }

    fn page_info(
        &self,
        asked: &Asked<'d>,
        value: impl Fn(&str) -> Result<String, Refusal>,
    ) -> Result<String, Refusal> {
        let mut pairs = vec![];
        for asked in self.document.select(&asked.selected, "PageInfo")? {
            let value = match asked.name {
                "__typename" => literal("PageInfo"),
                name => value(name)?,
            };
            pairs.push((key(&asked), self.document.budget.sql(value)?));
        }
        Ok(object(&pairs))
    }

    fn aggregates(&self, table: usize, asked: &Asked<'d>, row: &str) -> Result<String, Refusal> {
        let name = self.schema.name(Named::Aggregates(table));
        let known = self.document.fields(self.schema, Named::Aggregates(table));
        let mut pairs = vec![];
        for asked in self.document.select(&asked.selected, &name)? {
            let field = known.iter().find(|field| field.name == asked.name);
            let value = match (asked.name, field.map(|field| field.type_.named())) {
                ("__typename", _) => literal(&name),
                (function, Some(inner @ Named::AggregateOf(..))) => {
                    let name = self.schema.name(inner);
                    let columns = self.document.fields(self.schema, inner);
                    let mut pairs = vec![];
                    for asked in self.document.select(&asked.selected, &name)? {
                        if asked.name == "__typename" {
                            pairs.push((key(&asked), literal(&name)));
                            continue;
                        }
                        let field = columns.iter().rfind(|field| field.name == asked.name);
                        let field = field.ok_or_else(|| {
                            Refusal::new(format!(
                                "Unknown or invalid field \"{}\" selected on type \"{name}\"",
                                asked.name
                            ))
                        })?;
                        let column = &self.column(table, field.source).name;
                        // In full, whatever the column's precision.
                        let cast = if function == "avg" { "::numeric" } else { "" };
                        let value = format!("{function}({row}.{}{cast})", ident(column));
                        pairs.push((key(&asked), self.document.budget.sql(value)?));
                    }
                    object(&pairs)
                }
                (_, Some(_)) => "count(*)".into(),
                (other, None) => {
                    let message = format!("Unknown field \"{other}\" selected on type \"{name}\"");
                    return Err(Refusal::new(message));
                }
            };
            pairs.push((key(&asked), self.document.budget.sql(value)?));
        }
        Ok(object(&pairs))
    }

    /// As asked, and then by the primary key, so that there is only one order.
    fn orders(&self, table: usize, given: &Given) -> Vec<Order<'a>> {
        let inputs = self.document.inputs(self.schema, Named::OrderBy(table));
        let Given::List(items) = given else { return self.key_order(table) };
        let mut orders = vec![];
        for item in items {
            let Given::Object(fields) = item else { continue };
            for (name, direction) in fields {
                let input = inputs.iter().rfind(|input| input.name == *name);
                if let (Some(input), Given::Text(direction)) = (input, direction) {
                    orders.push(Order {
                        column: self.column(table, input.source),
                        ascending: direction.starts_with("Asc"),
                        nulls_first: direction.ends_with("First"),
                    });
                }
            }
        }
        orders.extend(self.key_order(table));
        orders
    }

    fn key_order(&self, table: usize) -> Vec<Order<'a>> {
        let key = self.schema.table(table).primary_key();
        key.map(|column| Order { column, ascending: true, nulls_first: false }).collect()
    }

    /// That a row comes after a cursor in the order, or before it when going `backwards`.
    fn beyond(
        &mut self,
        orders: &[Order<'a>],
        cursor: &[Given],
        row: &str,
        backwards: bool,
    ) -> Result<String, Refusal> {
        if cursor.len() > orders.len() {
            return Err(Refusal::new("orderBy clause incompatible with pagination cursor"));
        }
        let mut levels = String::new();
        for (value, order) in cursor.iter().zip(orders) {
            let value = self.bind(value, &order.column.sql_type)?;
            let column = format!("{row}.{}", ident(&order.column.name));
            let operator = if order.ascending != backwards { ">" } else { "<" };
            let nulls_first = order.nulls_first != backwards;
            levels += &self.document.budget.sql(format!(
                "(({column} {operator} {value} or ({column} is not null and {value} is null and {nulls_first})) or (({column} = {value} or ({column} is null and {value} is null)) and "
            ))?;
        }
        Ok(format!("{levels}false{}", "))".repeat(cursor.len())))
    }

    // Filters

    /// All of which must hold.
    fn conditions(
        &mut self,
        table: usize,
        filter: &Given,
        row: &str,
    ) -> Result<Vec<String>, Refusal> {
        let Given::Object(fields) = filter else { return Ok(vec![]) };
        let inputs = self.document.inputs(self.schema, Named::Filter(table));
        let mut conditions = vec![];
        for (name, given) in fields {
            let input = inputs.iter().rfind(|input| input.name == *name);
            let Some(input) = input.filter(|_| !given.is_nothing()) else { continue };
            match (input.source, given) {
                (Source::Shape, Given::List(items)) => {
                    let mut each = vec![];
                    for item in items {
                        let inner = self.conditions(table, item, row)?;
                        if !inner.is_empty() {
                            let inner = format!("({})", inner.join(" and "));
                            each.push(self.document.budget.sql(inner)?);
                        }
                    }
                    if !each.is_empty() {
                        conditions.push(format!("({})", each.join(&format!(" {name} "))));
                    }
                }
                (Source::Shape, given) => {
                    let inner = self.conditions(table, given, row)?;
                    if !inner.is_empty() {
                        conditions.push(format!("not ({})", inner.join(" and ")));
                    }
                }
                (_, given) => {
                    let Given::Object(tests) = given else { unreachable!("it was checked") };
                    for (operator, value) in
                        tests.iter().filter(|(_, value)| *value != Given::Absent)
                    {
                        let condition = self.condition(table, input, operator, value, row)?;
                        conditions.push(self.document.budget.sql(condition)?);
                    }
                }
            }
        }
        Ok(conditions)
    }

    fn condition(
        &mut self,
        table: usize,
        input: &Input,
        operator: &str,
        value: &Given,
        row: &str,
    ) -> Result<String, Refusal> {
        if input.source == Source::NodeId {
            let id = NodeId::read(self.document, value)?;
            if !id.is_of(self.schema.table(table)) {
                return Err(Refusal::new("nodeId belongs to a different collection"));
            }
            return self.is_node(&id, table, row);
        }
        let column = self.column(table, input.source);
        let left = format!("{row}.{}", ident(&column.name));
        let sql_type = &column.sql_type;
        let (operator, sql_type) = match operator {
            "is" => {
                return match value {
                    Given::Text(text) if text == "NULL" => Ok(format!("{left} is null")),
                    Given::Text(_) => Ok(format!("{left} is not null")),
                    _ => Err(Refusal::new("Error transpiling Is filter value type")),
                };
            }
            "in" => {
                let value = self.bind(value, &format!("{sql_type}[]"))?;
                return Ok(format!("{left} = any ({value})"));
            }
            "neq" => ("<>", sql_type.clone()),
            "lt" => ("<", sql_type.clone()),
            "lte" => ("<=", sql_type.clone()),
            "gt" => (">", sql_type.clone()),
            "gte" => (">=", sql_type.clone()),
            "startsWith" => ("^@", sql_type.clone()),
            "like" => ("like", sql_type.clone()),
            "ilike" => ("ilike", sql_type.clone()),
            "regex" => ("~", sql_type.clone()),
            "iregex" => ("~*", sql_type.clone()),
            "contains" => ("@>", format!("{sql_type}[]")),
            "containedBy" => ("<@", format!("{sql_type}[]")),
            "overlaps" => ("&&", format!("{sql_type}[]")),
            _ => ("=", sql_type.clone()),
        };
        let value = self.bind(value, &sql_type)?;
        Ok(format!("{left} {operator} {value}"))
    }

    fn is_node(&mut self, id: &NodeId, table: usize, row: &str) -> Result<String, Refusal> {
        let key: Vec<_> = self.schema.table(table).primary_key().collect();
        let (expected, given) = (key.len(), id.key.len());
        if expected != given {
            return Err(Refusal::new(format!(
                "Primary key column count mismatch. Expected {expected}, provided {given}"
            )));
        }
        let mut found = vec![];
        for (column, value) in key.into_iter().zip(&id.key) {
            let value = self.bind(value, &column.sql_type)?;
            found.push(format!("{row}.{} = {value}", ident(&column.name)));
        }
        Ok(found.join(" and "))
    }

    // Changes

    fn change(
        &mut self,
        field: &Field,
        asked: &Asked<'d>,
    ) -> Result<(String, Option<AtMost>), Refusal> {
        if let Source::Function(at) = field.source {
            let call = self.call(at, field, asked)?;
            return Ok((
                format!("with answer (a, n) as materialized (select {call}, 0::bigint)"),
                None,
            ));
        }
        self.check_arguments(field, asked)?;
        let named = field.type_.named();
        let table = named.table().expect("it changes a table");
        let here = self.schema.table(table);
        let name = name_of(here);
        let row = self.block()?;
        let readable = here.columns.iter().filter(|column| column.selectable);
        let readable: Vec<_> = readable.map(|column| ident(&column.name)).collect();
        let readable = readable.join(", ");
        let (statement, at_most) = match named {
            Named::InsertResponse(_) => {
                let objects = self.argument(field, asked, "objects")?;
                (format!("insert into {name}{}", self.inserted(table, &objects)?), None)
            }
            _ => {
                let set = match named {
                    Named::UpdateResponse(_) => {
                        let set = self.argument(field, asked, "set")?;
                        Some(self.assignments(table, &set)?)
                    }
                    _ => None,
                };
                let filter = self.argument(field, asked, "filter")?;
                let conditions = self.conditions(table, &filter, &row)?;
                let found = match conditions.is_empty() {
                    true => "true".into(),
                    false => conditions.join(" and "),
                };
                // One that is not a number counts as the default.
                let rows = match self.argument(field, asked, "atMost") {
                    Ok(Given::Int(rows)) => rows,
                    _ => 1,
                };
                match set {
                    Some(set) => {
                        let refusal = "update impacts too many records";
                        let sql = format!("update {name} {row} set {set} where {found}");
                        (sql, Some(AtMost { rows, refusal }))
                    }
                    None => {
                        let refusal = "delete impacts too many records";
                        let sql = format!("delete from {name} {row} where {found}");
                        (sql, Some(AtMost { rows, refusal }))
                    }
                }
            }
        };
        let answer = self.response(table, named, asked, &row)?;
        let sql = format!(
            "with changed as ({statement} returning {readable}), answer (a, n) as materialized (select (select {answer} from changed {row} limit 1), (select count(*) from changed))"
        );
        Ok((sql, at_most))
    }

    fn response(
        &mut self,
        table: usize,
        named: Named,
        asked: &Asked<'d>,
        row: &str,
    ) -> Result<String, Refusal> {
        let name = self.schema.name(named);
        let mut pairs = vec![];
        for asked in self.document.select(&asked.selected, &name)? {
            let value = match asked.name {
                "__typename" => literal(&name),
                "affectedCount" => "count(*)".into(),
                "records" => {
                    let node = self.node(table, &asked, row)?;
                    format!("coalesce(jsonb_agg({node}), '[]')")
                }
                _ => {
                    let what = match named {
                        Named::InsertResponse(_) => "insert",
                        Named::UpdateResponse(_) => "update",
                        _ => "delete",
                    };
                    return Err(Refusal::new(format!("unknown field in {what}")));
                }
            };
            pairs.push((key(&asked), self.document.budget.sql(value)?));
        }
        Ok(object(&pairs))
    }

    /// The columns any of the `objects` has, and their values.
    fn inserted(&mut self, table: usize, objects: &Given) -> Result<String, Refusal> {
        let inputs = self.document.inputs(self.schema, Named::InsertInput(table));
        let Given::List(objects) = objects else { unreachable!("the argument is a required list") };
        if objects.is_empty() {
            return Err(Refusal::new("At least one record must be provided to objects"));
        }
        fn given<'g>(object: &'g Given, name: &str) -> Option<&'g Given> {
            let Given::Object(fields) = object else { unreachable!("it was checked") };
            fields.iter().rfind(|(given, _)| given == name).map(|(_, value)| value)
        }
        let used = inputs
            .iter()
            .filter(|input| objects.iter().any(|object| given(object, &input.name).is_some()));
        let used: Vec<_> = used.collect();
        let mut rows = vec![];
        for object in objects {
            let mut values = vec![];
            for input in &used {
                let sql_type = &self.column(table, input.source).sql_type;
                values.push(match given(object, &input.name) {
                    None | Some(Given::Absent) => self.document.budget.sql("default".into())?,
                    Some(value) => self.bind(value, sql_type)?,
                });
            }
            rows.push(format!("({})", values.join(", ")));
        }
        let columns = used.iter().map(|input| ident(&self.column(table, input.source).name));
        let columns = columns.collect::<Vec<_>>().join(", ");
        Ok(format!("({columns}) values {}", rows.join(", ")))
    }

    fn assignments(&mut self, table: usize, set: &Given) -> Result<String, Refusal> {
        let inputs = self.document.inputs(self.schema, Named::UpdateInput(table));
        let Given::Object(fields) = set else { unreachable!("the argument is a required object") };
        let mut assignments = vec![];
        for (name, value) in fields.iter().filter(|(_, value)| *value != Given::Absent) {
            let input = inputs.iter().rfind(|input| input.name == *name);
            let input = input.expect("the value was checked against these");
            let column = self.column(table, input.source);
            let value = self.bind(value, &column.sql_type)?;
            assignments.push(format!("{} = {value}", ident(&column.name)));
        }
        match assignments.is_empty() {
            true => Err(Refusal::new("At least one mapping must be provided to set argument")),
            false => Ok(assignments.join(", ")),
        }
    }
}

/// Which record: its schema, its table and its primary key.
struct NodeId {
    schema: String,
    table: String,
    key: Vec<Given>,
}

impl NodeId {
    fn read(document: &Document, given: &Given) -> Result<Self, Refusal> {
        let wrong =
            |n: u8| Refusal::new(format!("Invalid value passed to nodeId argument. Error {n}"));
        let Given::Text(text) = given else {
            return Err(Refusal::new("Invalid value passed to nodeId argument, Error 1"));
        };
        let value = decoded(document, text, |n| wrong(n + 1))?;
        match value.as_array().map(Vec::as_slice) {
            None => Err(wrong(10)),
            Some([schema, table, key @ ..]) if !key.is_empty() => Ok(Self {
                schema: schema.as_str().ok_or_else(|| wrong(6))?.into(),
                table: table.as_str().ok_or_else(|| wrong(7))?.into(),
                key: key.iter().map(|part| document.given(part)).collect::<Result<_, _>>()?,
            }),
            Some(_) => Err(wrong(5)),
        }
    }

    fn is_of(&self, table: &Table) -> bool {
        (&self.schema, &self.table) == (&table.schema, &table.name)
    }
}

/// The JSON in an opaque word; `wrong` says which step fails.
fn decoded(
    document: &Document,
    word: &str,
    wrong: impl Fn(u8) -> Refusal,
) -> Result<Value, Refusal> {
    // Read, it takes many times the room.
    document.budget.spend(word.len() * 20)?;
    let bytes = STANDARD.decode(word).map_err(|_| wrong(1))?;
    let text = String::from_utf8(bytes).map_err(|_| wrong(2))?;
    serde_json::from_str(&text).map_err(|_| wrong(3))
}

fn unidentified() -> Refusal {
    Refusal::new("A cursor holds the primary key, which the role may not read")
}

fn name_of(table: &Table) -> String {
    format!("{}.{}", ident(&table.schema), ident(&table.name))
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// A JSON list of `values` that travels as one opaque word.
fn encoded(values: &str) -> String {
    format!(
        "translate(encode(convert_to(jsonb_build_array({values})::text, 'utf-8'), 'base64'), E'\\n', '')"
    )
}

fn object(pairs: &[(&str, String)]) -> String {
    let objects = pairs.chunks(PAIRS).map(|pairs| {
        let pairs = pairs.iter().map(|(key, value)| format!("{}, {value}", literal(key)));
        format!("jsonb_build_object({})", pairs.collect::<Vec<_>>().join(", "))
    });
    let objects = objects.collect::<Vec<_>>().join(" || ");
    if objects.is_empty() { "'{}'::jsonb".into() } else { objects }
}
