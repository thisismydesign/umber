//! The GraphQL types a catalog makes, and what each of their fields stands for in the database.
//!
//! Types are small values; their fields are worked out when somebody asks, so a schema is no bigger than its catalog.

use std::borrow::Cow;

use super::catalog::{Catalog, Column, ForeignKey, Function, Kind, Preset, Table, Type as SqlType};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(clippy::upper_case_acronyms)]
pub enum Scalar {
    ID,
    Int,
    Float,
    /// With the most characters it may have. GraphQL does not say so, but input is checked against it.
    String(Option<i32>),
    Boolean,
    Date,
    Time,
    Datetime,
    BigInt,
    UUID,
    JSON,
    Cursor,
    BigFloat,
    /// A type of PostgreSQL's that GraphQL has nothing for.
    Opaque,
}

impl Scalar {
    pub const ALL: [Self; 14] = [
        Self::ID,
        Self::Int,
        Self::Float,
        Self::String(None),
        Self::Boolean,
        Self::Date,
        Self::Time,
        Self::Datetime,
        Self::BigInt,
        Self::UUID,
        Self::JSON,
        Self::Cursor,
        Self::BigFloat,
        Self::Opaque,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::ID => "ID",
            Self::Int => "Int",
            Self::Float => "Float",
            Self::String(_) => "String",
            Self::Boolean => "Boolean",
            Self::Date => "Date",
            Self::Time => "Time",
            Self::Datetime => "Datetime",
            Self::BigInt => "BigInt",
            Self::UUID => "UUID",
            Self::JSON => "JSON",
            Self::Cursor => "Cursor",
            Self::BigFloat => "BigFloat",
            Self::Opaque => "Opaque",
        }
    }

    /// What a filter on it may ask, in alphabetical order.
    fn operators(self) -> &'static [&'static str] {
        match self {
            Self::ID => &["eq"],
            Self::Boolean | Self::Opaque => &["eq", "is"],
            Self::UUID => &["eq", "in", "is", "neq"],
            Self::String(_) => &[
                "eq",
                "gt",
                "gte",
                "ilike",
                "in",
                "iregex",
                "is",
                "like",
                "lt",
                "lte",
                "neq",
                "regex",
                "startsWith",
            ],
            Self::JSON | Self::Cursor => &[],
            _ => &["eq", "gt", "gte", "in", "is", "lt", "lte", "neq"],
        }
    }

    fn fits_in_a_list_filter(self) -> bool {
        !matches!(self, Self::ID | Self::JSON | Self::Cursor | Self::Opaque)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Aggregate {
    Sum,
    Avg,
    Min,
    Max,
}

impl Aggregate {
    const ALL: [Self; 4] = [Self::Sum, Self::Avg, Self::Min, Self::Max];

    /// As a field and as PostgreSQL's function, in a type's name, and in words.
    pub fn names(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Sum => ("sum", "Sum", "summation", "Sum"),
            Self::Avg => ("avg", "Avg", "average", "Average"),
            Self::Min => ("min", "Min", "minimum", "Minimum"),
            Self::Max => ("max", "Max", "maximum", "Maximum"),
        }
    }

    /// What it makes of a column, if it can do anything with it.
    fn of(self, base: &SqlType, column: &Column) -> Option<Scalar> {
        if base.kind != Kind::Other {
            return None;
        }
        let whole = matches!(base.name.as_str(), "int2" | "int4" | "int8");
        let number =
            whole || matches!(base.name.as_str(), "float4" | "float8" | "numeric" | "money");
        match (self, base.name.as_str()) {
            (Self::Sum, _) if whole => Some(Scalar::BigInt),
            (Self::Sum | Self::Avg, _) => number.then_some(Scalar::BigFloat),
            (_, "int2" | "int4") => Some(Scalar::Int),
            (_, "int8") => Some(Scalar::BigInt),
            (_, "float4" | "float8" | "numeric") => Some(Scalar::BigFloat),
            (_, "money") => Some(Scalar::Opaque),
            (_, "text" | "varchar" | "char" | "bpchar" | "name" | "citext") => {
                Some(Scalar::String(column.max_length))
            }
            (_, "date") => Some(Scalar::Date),
            (_, "time" | "timetz") => Some(Scalar::Time),
            (_, "timestamp" | "timestamptz") => Some(Scalar::Datetime),
            (_, "bool") => Some(Scalar::Boolean),
            _ => None,
        }
    }
}

/// A type with a name. Numbers are places in the catalog's lists of tables and types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Named {
    Scalar(Scalar),
    Enum(usize),
    /// One that is the same in every schema; `fixed.json` has them.
    Fixed(&'static str),
    Query,
    Mutation,
    NodeInterface,
    Node(usize),
    Edge(usize),
    Connection(usize),
    Aggregates(usize),
    AggregateOf(usize, Aggregate),
    InsertInput(usize),
    InsertResponse(usize),
    UpdateInput(usize),
    UpdateResponse(usize),
    DeleteResponse(usize),
    Filter(usize),
    OrderBy(usize),
    ScalarFilter(Scalar),
    EnumFilter(usize),
    ListFilter(Scalar),
}

pub const FILTER_IS: &str = "FilterIs";
pub const DIRECTION: &str = "OrderByDirection";
pub const PAGE_INFO: &str = "PageInfo";

impl Named {
    /// The table a type is about, of those that are about one.
    pub fn table(self) -> Option<usize> {
        match self {
            Self::Node(table)
            | Self::Edge(table)
            | Self::Connection(table)
            | Self::Aggregates(table)
            | Self::AggregateOf(table, _)
            | Self::InsertInput(table)
            | Self::InsertResponse(table)
            | Self::UpdateInput(table)
            | Self::UpdateResponse(table)
            | Self::DeleteResponse(table)
            | Self::Filter(table)
            | Self::OrderBy(table) => Some(table),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    Named(Named),
    List(Box<Type>),
    Required(Box<Type>),
}

impl From<Named> for Type {
    fn from(named: Named) -> Self {
        Self::Named(named)
    }
}

impl From<Scalar> for Type {
    fn from(scalar: Scalar) -> Self {
        Self::Named(Named::Scalar(scalar))
    }
}

impl Type {
    pub fn required(self) -> Self {
        Self::Required(Box::new(self))
    }

    fn list(self) -> Self {
        Self::List(Box::new(self))
    }

    /// Without what says how many there are.
    pub fn named(&self) -> Named {
        match self {
            Self::Named(named) => *named,
            Self::List(inner) | Self::Required(inner) => inner.named(),
        }
    }

    fn optional(self) -> Self {
        match self {
            Self::Required(inner) => *inner,
            other => other,
        }
    }
}

/// What a field stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Whatever the type says.
    Shape,
    /// A place among the table's columns.
    Column(usize),
    NodeId,
    /// A place among the catalog's functions.
    Function(usize),
    /// A place among the catalog's foreign keys, and whether it is the other side's.
    Reference(usize, bool),
}

#[derive(Clone)]
pub struct Field {
    pub name: String,
    pub description: Option<String>,
    pub type_: Type,
    pub arguments: Vec<Input>,
    pub source: Source,
}

/// An argument, or a field of an input type.
#[derive(Clone)]
pub struct Input {
    pub name: String,
    pub description: Option<&'static str>,
    pub own_description: Option<String>,
    pub type_: Type,
    /// As GraphQL writes it.
    pub default: Option<String>,
    pub source: Source,
}

impl Field {
    fn new(name: impl Into<String>, type_: impl Into<Type>) -> Self {
        let (name, type_) = (name.into(), type_.into());
        Self { name, description: None, type_, arguments: vec![], source: Source::Shape }
    }

    fn about(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    fn from(mut self, source: Source) -> Self {
        self.source = source;
        self
    }

    fn taking(mut self, arguments: Vec<Input>) -> Self {
        self.arguments = arguments;
        self
    }
}

impl Input {
    fn new(name: impl Into<String>, type_: impl Into<Type>) -> Self {
        Self {
            name: name.into(),
            description: None,
            own_description: None,
            type_: type_.into(),
            default: None,
            source: Source::Shape,
        }
    }

    fn about(mut self, description: &'static str) -> Self {
        self.description = Some(description);
        self
    }

    fn from(mut self, source: Source) -> Self {
        self.source = source;
        self
    }

    pub fn description(&self) -> Option<&str> {
        self.own_description.as_deref().or(self.description)
    }
}

/// What a role can ask.
pub struct Schema {
    pub catalog: Catalog,
    /// The entry points, sorted by name.
    pub query: Vec<Field>,
    pub mutation: Vec<Field>,
}

/// What a page holds unless a comment says otherwise.
const MAX_ROWS: u64 = 30;

impl Schema {
    pub fn new(catalog: Catalog) -> Self {
        let mut schema = Self { catalog, query: vec![], mutation: vec![] };
        schema.query = schema.entries();
        schema.mutation = schema.mutations();
        schema
    }

    pub fn table(&self, at: usize) -> &Table {
        &self.catalog.tables[at]
    }

    pub fn key(&self, at: usize) -> &ForeignKey {
        &self.catalog.foreign_keys[at]
    }

    pub fn function(&self, at: usize) -> &Function {
        &self.catalog.functions[at]
    }

    pub fn enumeration(&self, at: usize) -> &SqlType {
        &self.catalog.types[at]
    }

    pub fn max_rows(&self, table: usize) -> u64 {
        let table = self.table(table);
        let schema = self.catalog.settings(&table.schema);
        table.settings.max_rows.or(schema.max_rows).unwrap_or(MAX_ROWS)
    }

    // Names

    fn inflects(&self, schema: &str) -> bool {
        self.catalog.settings(schema).inflect_names
    }

    fn table_name<'a>(&'a self, table: &'a Table) -> Cow<'a, str> {
        match &table.settings.name {
            Some(name) => name.into(),
            None => type_name(&table.name, self.inflects(&table.schema)),
        }
    }

    pub fn column_name(&self, table: &Table, column: &Column) -> String {
        let inflect = self.inflects(&table.schema);
        match &column.settings.name {
            Some(name) => name.clone(),
            None if inflect => lower_first(&type_name(&column.name, true)),
            None => column.name.clone(),
        }
    }

    fn function_name(&self, function: &Function) -> String {
        let name = function.name.strip_prefix('_').unwrap_or(&function.name);
        match &function.settings.name {
            Some(name) => name.clone(),
            None => lower_first(&type_name(name, self.inflects(&function.schema))),
        }
    }

    pub fn argument_name(&self, function: &Function, argument: &str) -> String {
        lower_first(&type_name(argument, self.inflects(&function.schema)))
    }

    /// What a row calls the one it refers to, or the ones that refer to it.
    fn reference_name(&self, key: &ForeignKey, table: &Table, inbound: bool) -> String {
        let (given, columns) = match inbound {
            false => (&key.settings.foreign_name, &key.from_columns),
            true => (&key.settings.local_name, &key.to_columns),
        };
        if let Some(name) = given {
            return name.clone();
        }
        let base = lower_first(&self.table_name(table));
        if inbound && !table.is_unique_by(&key.from_columns) {
            return format!("{base}Collection");
        }
        let inflect = self.inflects(&table.schema);
        let suffix = if inflect { "_id" } else { "Id" };
        match columns.as_slice() {
            [column] => column
                .strip_suffix(suffix)
                .map_or(base, |stem| lower_first(&type_name(stem, inflect))),
            _ => base,
        }
    }

    pub fn name(&self, named: Named) -> String {
        let of =
            |table: usize, suffix: &str| format!("{}{suffix}", self.table_name(self.table(table)));
        match named {
            Named::Scalar(scalar) => scalar.name().into(),
            Named::Enum(at) => {
                let each = self.enumeration(at);
                match &each.settings.name {
                    Some(name) => name.clone(),
                    None => type_name(&each.name, self.inflects(&each.schema)).into(),
                }
            }
            Named::Fixed(name) => name.into(),
            Named::Query => "Query".into(),
            Named::Mutation => "Mutation".into(),
            Named::NodeInterface => "Node".into(),
            Named::Node(table) => of(table, ""),
            Named::Edge(table) => of(table, "Edge"),
            Named::Connection(table) => of(table, "Connection"),
            Named::Aggregates(table) => of(table, "Aggregate"),
            Named::AggregateOf(table, what) => {
                of(table, &format!("{}AggregateResult", what.names().1))
            }
            Named::InsertInput(table) => of(table, "InsertInput"),
            Named::InsertResponse(table) => of(table, "InsertResponse"),
            Named::UpdateInput(table) => of(table, "UpdateInput"),
            Named::UpdateResponse(table) => of(table, "UpdateResponse"),
            Named::DeleteResponse(table) => of(table, "DeleteResponse"),
            Named::Filter(table) => of(table, "Filter"),
            Named::OrderBy(table) => of(table, "OrderBy"),
            Named::ScalarFilter(scalar) => format!("{}Filter", scalar.name()),
            Named::EnumFilter(at) => format!("{}Filter", self.name(Named::Enum(at))),
            Named::ListFilter(scalar) => format!("{}ListFilter", scalar.name()),
        }
    }

    pub fn description(&self, named: Named) -> Option<String> {
        let node = |table: usize| self.name(Named::Node(table));
        match named {
            Named::Query => Some("The root type for querying data".into()),
            Named::Mutation => Some("The root type for creating and mutating data".into()),
            Named::Node(table) => self.table(table).settings.description.clone(),
            Named::Aggregates(table) => Some(format!("Aggregate results for `{}`", node(table))),
            Named::AggregateOf(table, what) => {
                Some(format!("Result of {} aggregation for `{}`", what.names().2, node(table)))
            }
            Named::ScalarFilter(_) | Named::EnumFilter(_) | Named::ListFilter(_) => {
                let name = self.name(named);
                let on = name.strip_suffix("Filter").unwrap_or(&name);
                Some(format!("Boolean expression comparing fields on type \"{on}\""))
            }
            _ => None,
        }
    }

    /// The schema of the database a type comes from, if it comes from one.
    pub fn origin(&self, named: Named) -> Option<&str> {
        match (named, named.table()) {
            (Named::Enum(at), _) => Some(&self.enumeration(at).schema),
            (_, table) => table.map(|table| self.table(table).schema.as_str()),
        }
    }

    // What is there

    fn is_readable(&self, table: &Table) -> bool {
        is_name(&self.table_name(table))
            && table.primary_key().next().is_some()
            && table.columns.iter().any(|column| column.selectable)
    }

    fn is_insertable(&self, table: &Table) -> bool {
        self.is_readable(table) && table.columns.iter().any(|column| column.insertable)
    }

    fn is_updatable(&self, table: &Table) -> bool {
        self.is_readable(table) && table.columns.iter().any(|column| column.updatable)
    }

    fn is_deletable(&self, table: &Table) -> bool {
        self.is_readable(table) && table.deletable
    }

    /// Every type, sorted by name.
    pub fn types(&self) -> Vec<Named> {
        let fixed = super::introspect::fixed().into_keys();
        let fixed = fixed.filter(|name| Scalar::ALL.iter().all(|scalar| scalar.name() != *name));
        let mut types: Vec<_> = fixed.map(Named::Fixed).collect();
        types.extend(Scalar::ALL.map(Named::Scalar));
        for scalar in Scalar::ALL {
            if !scalar.operators().is_empty() {
                types.push(Named::ScalarFilter(scalar));
            }
            if scalar.fits_in_a_list_filter() {
                types.push(Named::ListFilter(scalar));
            }
        }
        types.extend([Named::Query, Named::NodeInterface]);
        if !self.mutation.is_empty() {
            types.push(Named::Mutation);
        }
        for (at, table) in self.catalog.tables.iter().enumerate() {
            if !self.is_readable(table) {
                continue;
            }
            types.extend([
                Named::Node(at),
                Named::Edge(at),
                Named::Connection(at),
                Named::Filter(at),
                Named::OrderBy(at),
            ]);
            if self.is_insertable(table) {
                types.extend([Named::InsertInput(at), Named::InsertResponse(at)]);
            }
            if self.is_updatable(table) {
                types.extend([Named::UpdateInput(at), Named::UpdateResponse(at)]);
            }
            if self.is_deletable(table) {
                types.push(Named::DeleteResponse(at));
            }
            if table.settings.aggregate.enabled {
                types.push(Named::Aggregates(at));
                let useful = Aggregate::ALL.into_iter().map(|what| Named::AggregateOf(at, what));
                types.extend(useful.filter(|each| !self.fields(*each).is_empty()));
            }
        }
        for (at, each) in self.catalog.types.iter().enumerate() {
            if each.kind == Kind::Enum && each.usable && self.catalog.offers(&each.schema) {
                types.extend([Named::Enum(at), Named::EnumFilter(at)]);
            }
        }
        types.sort_by_cached_key(|each| self.name(*each));
        types
    }

    /// The type of a value of PostgreSQL's type `oid`, or of rows of it when there are `many`.
    fn type_of(&self, oid: u32, max_length: Option<i32>, many: bool) -> Option<Type> {
        let base = self.catalog.type_at(oid)?;
        if many && base.kind != Kind::Table {
            return None;
        }
        match base.kind {
            Kind::Other => Some(scalar(base, max_length).into()),
            Kind::Array => {
                let element = self.catalog.type_at(base.element?).filter(|each| each.usable)?;
                let inner = self.type_of(element.oid, None, false)?;
                Some(inner.list())
            }
            Kind::Enum if self.catalog.offers(&base.schema) => {
                let at = self.catalog.types.iter().position(|each| each.oid == oid);
                at.map(|at| Named::Enum(at).into())
            }
            Kind::Enum => Some(Scalar::Opaque.into()),
            Kind::Table => {
                let table = self.catalog.table_at(base.relation?)?;
                Some(match many {
                    true => Named::Connection(table).into(),
                    false => Named::Node(table).into(),
                })
            }
            Kind::Composite => None,
        }
    }

    /// Of a column that is a plain value or a list of them.
    fn column_type(&self, column: &Column) -> Option<Type> {
        let type_ = self.type_of(column.type_oid, column.max_length, false)?;
        match (type_.named(), column.required) {
            (Named::Node(_), _) => None,
            (_, true) => Some(type_.required()),
            (_, false) => Some(type_),
        }
    }

    fn columns(&self, table: usize) -> impl Iterator<Item = (Source, &Column, String, Type)> {
        let table = self.table(table);
        table.columns.iter().enumerate().filter_map(move |(at, column)| {
            let type_ = self.column_type(column)?;
            Some((Source::Column(at), column, self.column_name(table, column), type_))
        })
    }

    /// Of a type that has some; none of any other.
    pub fn fields(&self, named: Named) -> Vec<Field> {
        let node = |table: usize| Type::from(Named::Node(table)).required();
        let int = || Type::from(Scalar::Int).required();
        let response = |table: usize| {
            vec![
                Field::new("affectedCount", int())
                    .about("Count of the records impacted by the mutation"),
                Field::new("records", node(table).list().required())
                    .about("Array of records impacted by the mutation"),
            ]
        };
        match named {
            Named::Query => self.query.clone(),
            Named::Mutation => self.mutation.clone(),
            Named::NodeInterface => vec![
                Field::new("nodeId", Type::from(Scalar::ID).required())
                    .about("Retrieves a record by `ID`"),
            ],
            Named::Node(table) => self.node_fields(table),
            Named::Edge(table) => vec![
                Field::new("cursor", Type::from(Scalar::String(None)).required()),
                Field::new("node", node(table)),
            ],
            Named::Connection(table) => {
                let edge = Type::from(Named::Edge(table)).required();
                let page = Type::from(Named::Fixed(PAGE_INFO)).required();
                let mut fields =
                    vec![Field::new("edges", edge.list().required()), Field::new("pageInfo", page)];
                let settings = &self.table(table).settings;
                if settings.total_count.enabled {
                    let count = Field::new("totalCount", int());
                    let count =
                        count.about("The total number of records matching the `filter` criteria");
                    fields.push(count);
                }
                if settings.aggregate.enabled {
                    fields.push(Field::new("aggregate", Named::Aggregates(table)).about(format!(
                        "Aggregate functions calculated on the collection of `{}`",
                        self.name(Named::Node(table))
                    )));
                }
                fields
            }
            Named::Aggregates(table) => {
                let mut fields = vec![
                    Field::new("count", int()).about("The number of records matching the query"),
                ];
                for what in Aggregate::ALL {
                    let (name, _, word, _) = what.names();
                    let inner = Named::AggregateOf(table, what);
                    if !self.fields(inner).is_empty() {
                        let on = match what {
                            Aggregate::Sum | Aggregate::Avg => "numeric",
                            Aggregate::Min | Aggregate::Max => "comparable",
                        };
                        let about = format!("{} aggregates for {on} fields", upper_first(word));
                        fields.push(Field::new(name, inner).about(about));
                    }
                }
                fields
            }
            Named::AggregateOf(at, what) => {
                let table = self.table(at);
                let columns = table.columns.iter().enumerate().filter_map(|(place, column)| {
                    let base = self.catalog.type_at(column.type_oid)?;
                    let name = self.column_name(table, column);
                    let about = format!("{} of {name} across all matching records", what.names().3);
                    let field = Field::new(name, what.of(base, column)?);
                    Some(field.about(about).from(Source::Column(place)))
                });
                columns.collect()
            }
            Named::InsertResponse(table)
            | Named::UpdateResponse(table)
            | Named::DeleteResponse(table) => response(table),
            _ => vec![],
        }
    }

    fn node_fields(&self, at: usize) -> Vec<Field> {
        let table = self.table(at);
        let mut fields = vec![];
        if table.is_identified() {
            let id = Field::new("nodeId", Type::from(Scalar::ID).required());
            fields.push(id.about("Globally Unique Record Identifier").from(Source::NodeId));
        }
        for (source, column, name, type_) in self.columns(at) {
            if column.selectable && is_name(&name) {
                let mut field = Field::new(name, type_).from(source);
                field.description = column.settings.description.clone();
                fields.push(field);
            }
        }
        for inbound in [false, true] {
            for (place, key) in self.catalog.foreign_keys.iter().enumerate() {
                let (here, there) = if inbound { (key.to, key.from) } else { (key.from, key.to) };
                let other = self.catalog.table_at(there).filter(|_| here == table.oid);
                let Some(other) = other.filter(|other| self.is_readable(self.table(*other))) else {
                    continue;
                };
                let other_table = self.table(other);
                let name = self.reference_name(key, other_table, inbound);
                let field = if inbound && !other_table.is_unique_by(&key.from_columns) {
                    Field::new(name, Named::Connection(other)).taking(self.page_arguments(other))
                } else {
                    let certain = !inbound && !other_table.secured && {
                        let mut columns = key.from_columns.iter();
                        columns.any(|name| table.column(name).is_some_and(|column| column.required))
                    };
                    let one = Type::from(Named::Node(other));
                    Field::new(name, if certain { one.required() } else { one })
                };
                fields.push(field.from(Source::Reference(place, inbound)));
            }
        }
        // A function takes the whole row, so the role must be able to read all of it.
        for (place, function) in self.catalog.functions.iter().enumerate() {
            let takes_row = matches!(function.arguments.as_slice(), [only]
                if self.catalog.type_at(only.type_oid).is_some_and(|t| t.relation == Some(table.oid)));
            if !(table.selectable && function.executable && takes_row) {
                continue;
            }
            let name = self.function_name(function);
            let type_ = self.type_of(function.returns, None, function.many);
            // One row needs no key to be found by, but a page of them needs an order.
            let type_ = type_.filter(|type_| match type_.named() {
                Named::Connection(rows) => self.is_readable(self.table(rows)),
                _ => true,
            });
            let Some(type_) = type_.filter(|_| is_name(&name)) else { continue };
            let mut field = Field::new(name, type_).from(Source::Function(place));
            if let Named::Connection(rows) = field.type_.named() {
                field.arguments = self.page_arguments(rows);
            }
            field.description = function.settings.description.clone();
            fields.push(field);
        }
        fields
    }

    fn page_arguments(&self, table: usize) -> Vec<Input> {
        let order = Type::from(Named::OrderBy(table)).required().list();
        vec![
            Input::new("first", Scalar::Int).about("Query the first `n` records in the collection"),
            Input::new("last", Scalar::Int).about("Query the last `n` records in the collection"),
            Input::new("before", Scalar::Cursor)
                .about("Query values in the collection before the provided cursor"),
            Input::new("after", Scalar::Cursor)
                .about("Query values in the collection after the provided cursor"),
            Input::new("offset", Scalar::Int).about(
                "Skip n values from the after cursor. Alternative to cursor pagination. Backward pagination not supported.",
            ),
            Input::new("filter", Named::Filter(table))
                .about("Filters to apply to the results set when querying from the collection"),
            Input::new("orderBy", order).about("Sort order to apply to the collection"),
        ]
    }

    fn entries(&self) -> Vec<Field> {
        let id = Input::new("nodeId", Type::from(Scalar::ID).required()).about("The record's `ID`");
        let mut fields = vec![
            Field::new("node", Named::NodeInterface)
                .about("Retrieve a record by its `ID`")
                .taking(vec![id]),
        ];
        for (at, table) in self.catalog.tables.iter().enumerate() {
            if !self.is_readable(table) {
                continue;
            }
            let name = self.table_name(table);
            let start = lower_first(&name);
            let all = Type::from(Named::Connection(at)).required();
            fields.push(
                Field::new(format!("{start}Collection"), all)
                    .about(format!("A pagable collection of type `{name}`"))
                    .taking(self.page_arguments(at)),
            );
            if table.primary_key().all(|column| identifies(&column.sql_type)) {
                let key = |column: &Column| {
                    let place = table.columns.iter().position(|each| each.name == column.name);
                    let type_ = self.column_type(column)?.optional().required();
                    let mut input = Input::new(self.column_name(table, column), type_);
                    input.own_description = Some(format!("The record's `{}` value", column.name));
                    Some(input.from(Source::Column(place?)))
                };
                fields.push(
                    Field::new(format!("{start}ByPk"), Named::Node(at))
                        .about(format!("Retrieve a record of type `{name}` by its primary key"))
                        .taking(table.primary_key().filter_map(key).collect()),
                );
            }
        }
        self.with_functions(fields, false)
    }

    fn mutations(&self) -> Vec<Field> {
        let mut fields = vec![];
        for (at, table) in self.catalog.tables.iter().enumerate() {
            let name = self.table_name(table);
            let filter = || {
                Input::new("filter", Named::Filter(at))
                    .about("Restricts the mutation's impact to records matching the criteria")
            };
            let at_most = || {
                let mut input = Input::new("atMost", Type::from(Scalar::Int).required()).about(
                    "The maximum number of records in the collection permitted to be affected",
                );
                input.default = Some("1".into());
                input
            };
            if self.is_insertable(table) {
                let objects = Type::from(Named::InsertInput(at)).required().list().required();
                fields.push(
                    Field::new(format!("insertInto{name}Collection"), Named::InsertResponse(at))
                        .about(format!("Adds one or more `{name}` records to the collection"))
                        .taking(vec![Input::new("objects", objects)]),
                );
            }
            if self.is_updatable(table) {
                let set = Input::new("set", Type::from(Named::UpdateInput(at)).required()).about(
                    "Fields that are set will be updated for all records matching the `filter`",
                );
                let response = Type::from(Named::UpdateResponse(at)).required();
                fields.push(
                    Field::new(format!("update{name}Collection"), response)
                        .about(format!("Updates zero or more records in the `{name}` collection"))
                        .taking(vec![set, filter(), at_most()]),
                );
            }
            if self.is_deletable(table) {
                let response = Type::from(Named::DeleteResponse(at)).required();
                fields.push(
                    Field::new(format!("deleteFrom{name}Collection"), response)
                        .about(format!("Deletes zero or more records from the `{name}` collection"))
                        .taking(vec![filter(), at_most()]),
                );
            }
        }
        self.with_functions(fields, true)
    }

    /// Adds the functions that are entry points themselves, unless their name is taken.
    fn with_functions(&self, mut fields: Vec<Field>, volatile: bool) -> Vec<Field> {
        let functions = &self.catalog.functions;
        let mut added = vec![];
        for (place, function) in functions.iter().enumerate() {
            let alone = functions.iter().filter(|other| other.name == function.name).count() == 1;
            if function.volatile != volatile || !function.executable || !alone {
                continue;
            }
            let field = self.function_field(place, function);
            added.extend(field.filter(|field| fields.iter().all(|other| other.name != field.name)));
        }
        fields.extend(added);
        fields.sort_by(|a, b| a.name.cmp(&b.name));
        fields
    }

    fn function_field(&self, place: usize, function: &Function) -> Option<Field> {
        let returns = self.catalog.type_at(function.returns)?;
        let plain = |base: &SqlType| match base.kind {
            Kind::Other => true,
            Kind::Array => {
                let element = base.element.and_then(|oid| self.catalog.type_at(oid));
                element.is_some_and(|element| element.kind == Kind::Other)
            }
            _ => false,
        };
        let only_for_triggers =
            matches!(returns.name.as_str(), "record" | "trigger" | "event_trigger");
        if only_for_triggers || !(plain(returns) || returns.kind == Kind::Table) {
            return None;
        }
        let name = self.function_name(function);
        let mut arguments = vec![];
        for argument in &function.arguments {
            let base = self.catalog.type_at(argument.type_oid).filter(|base| plain(base))?;
            let type_ = self.type_of(base.oid, None, false)?;
            let name = self.argument_name(function, argument.name.as_ref()?);
            let mut input = match argument.preset {
                Preset::None => Input::new(name, type_.required()),
                _ => Input::new(name, type_),
            };
            if let Preset::Is(value) = &argument.preset {
                input.default = Some(value.clone());
            }
            arguments.push(input);
        }
        let type_ = self.type_of(function.returns, None, function.many)?;
        if let Named::Node(rows) | Named::Connection(rows) = type_.named()
            && !self.is_readable(self.table(rows))
        {
            return None;
        }
        if let Named::Connection(rows) = type_.named() {
            let page = self.page_arguments(rows);
            if arguments.iter().any(|own| page.iter().any(|other| other.name == own.name)) {
                return None;
            }
            arguments.extend(page);
        }
        let mut field = Field::new(name, type_).taking(arguments).from(Source::Function(place));
        field.description = function.settings.description.clone();
        is_name(&field.name).then_some(field)
    }

    /// Of an input type; none of any other.
    pub fn inputs(&self, named: Named) -> Vec<Input> {
        let is = || Input::new("is", Named::Fixed(FILTER_IS));
        let compare = |operators: &[&str], what: Type| {
            let inputs = operators.iter().map(|operator| match *operator {
                "is" => is(),
                "in" => Input::new("in", what.clone().required().list()),
                operator => Input::new(operator, what.clone()),
            });
            inputs.collect()
        };
        match named {
            Named::ScalarFilter(scalar) => compare(scalar.operators(), scalar.into()),
            Named::EnumFilter(at) => compare(&["eq", "in", "is", "neq"], Named::Enum(at).into()),
            Named::ListFilter(scalar) => {
                let list = Type::from(scalar).required().list();
                let mut inputs: Vec<_> = ["containedBy", "contains", "eq"]
                    .map(|name| Input::new(name, list.clone()))
                    .into();
                inputs.extend([is(), Input::new("overlaps", list)]);
                inputs
            }
            Named::InsertInput(table) | Named::UpdateInput(table) => {
                let inserts = matches!(named, Named::InsertInput(_));
                let columns = self.columns(table).filter(|(_, column, ..)| {
                    let allowed = if inserts { column.insertable } else { column.updatable };
                    allowed && !column.filled
                });
                // A trigger may fill in what a column requires, so nothing is required here.
                let inputs = columns.map(|(source, _, name, type_)| {
                    Input::new(name, type_.optional()).from(source)
                });
                inputs.collect()
            }
            Named::OrderBy(table) => {
                let columns = self.table(table).columns.iter().enumerate();
                let inputs = columns.filter_map(|(at, column)| {
                    let base = self.catalog.type_at(column.type_oid)?;
                    let sortable = column.selectable
                        && !column.sql_type.ends_with("[]")
                        && base.kind != Kind::Composite
                        && !matches!(column.sql_type.as_str(), "json" | "jsonb");
                    let name = self.column_name(self.table(table), column);
                    let input = Input::new(name, Named::Fixed(DIRECTION)).from(Source::Column(at));
                    Some(input).filter(|input| sortable && is_name(&input.name))
                });
                inputs.collect()
            }
            Named::Filter(table) => self.filter_inputs(table),
            _ => vec![],
        }
    }

    fn filter_inputs(&self, table: usize) -> Vec<Input> {
        let mut inputs = vec![];
        for (source, column, name, type_) in self.columns(table) {
            // These two have no equality.
            let comparable = !matches!(column.sql_type.as_str(), "json" | "jsonb");
            let is_list = matches!(type_.clone().optional(), Type::List(_));
            let filter = match type_.named() {
                Named::Scalar(scalar) if !is_list => Named::ScalarFilter(scalar),
                Named::Enum(at) if !is_list => Named::EnumFilter(at),
                Named::Scalar(scalar) if scalar.fits_in_a_list_filter() => {
                    Named::ListFilter(scalar)
                }
                _ => continue,
            };
            if column.selectable && comparable && is_name(&name) {
                inputs.push(Input::new(name, filter).from(source));
            }
        }
        // A column of the same name takes the place of one of these.
        let taken = |name: &str, inputs: &[Input]| inputs.iter().any(|input| input.name == name);
        let each = Type::from(Named::Filter(table));
        let several = each.clone().required().list();
        let combined = [
            (
                "and",
                several.clone(),
                "Returns true only if all its inner filters are true, otherwise returns false",
            ),
            (
                "or",
                several,
                "Returns true if at least one of its inner filters is true, otherwise returns false",
            ),
            ("not", each, "Negates a filter"),
        ];
        let combined = combined.into_iter().filter(|(name, ..)| !taken(name, &inputs));
        let combined: Vec<_> =
            combined.map(|(name, type_, about)| Input::new(name, type_).about(about)).collect();
        if self.table(table).is_identified() {
            let id = Input::new("nodeId", Named::ScalarFilter(Scalar::ID));
            inputs.push(id.from(Source::NodeId));
        }
        inputs.extend(combined);
        inputs
    }
}

fn scalar(base: &SqlType, max_length: Option<i32>) -> Scalar {
    match base.name.as_str() {
        "citext" => Scalar::String(None),
        // Another schema may have a type of the same name as one of PostgreSQL's.
        _ if base.schema != "pg_catalog" => Scalar::Opaque,
        "int8" => Scalar::BigInt,
        "bool" => Scalar::Boolean,
        "date" => Scalar::Date,
        "timestamptz" | "timestamp" => Scalar::Datetime,
        "float4" | "float8" => Scalar::Float,
        "int2" | "int4" => Scalar::Int,
        "json" | "jsonb" => Scalar::JSON,
        "time" => Scalar::Time,
        "uuid" => Scalar::UUID,
        "numeric" => Scalar::BigFloat,
        "text" => Scalar::String(None),
        "char" | "bpchar" | "varchar" => Scalar::String(max_length),
        _ => Scalar::Opaque,
    }
}

/// Whether a key of this type can be an argument on its own.
fn identifies(sql_type: &str) -> bool {
    matches!(sql_type, "integer" | "bigint" | "smallint" | "text" | "citext" | "uuid")
}

/// `account_holder` as `AccountHolder` when names are inflected.
fn type_name(name: &str, inflect: bool) -> Cow<'_, str> {
    if !inflect {
        return name.into();
    }
    let mut start = true;
    let mut inflected = String::with_capacity(name.len());
    for letter in name.chars() {
        match start {
            true => inflected.extend(letter.to_uppercase()),
            false => inflected.push(letter),
        }
        start = !letter.is_alphanumeric();
    }
    inflected.replace('_', "").into()
}

fn lower_first(name: &str) -> String {
    let mut letters = name.chars();
    letters.next().map_or_else(String::new, |first| first.to_lowercase().chain(letters).collect())
}

fn upper_first(name: &str) -> String {
    let mut letters = name.chars();
    letters.next().map_or_else(String::new, |first| first.to_uppercase().chain(letters).collect())
}

/// GraphQL can only say names of these letters.
fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflects_names() {
        for (name, inflected) in [
            ("blog_post", "BlogPost"),
            ("account_BY_email", "AccountBYEmail"),
            ("_x__y", "XY"),
            ("odd Name", "Odd Name"),
        ] {
            assert_eq!(type_name(name, true), inflected);
            assert_eq!(type_name(name, false), name);
        }
        assert_eq!((lower_first("Ada"), lower_first("")), ("ada".into(), String::new()));
        assert_eq!(upper_first("ada"), "Ada");
        assert!(is_name("_a1") && !is_name("1a") && !is_name("a-b") && !is_name(""));
    }
}
