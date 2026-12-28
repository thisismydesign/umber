//! What a role finds in the database: the tables, columns, keys, types and functions a GraphQL schema is made of, with
//! what `@graphql(…)` in their comments says about them.

use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sqlx::PgConnection;

use super::Refusal;

const QUERY: &str = include_str!("catalog.sql");

#[derive(Deserialize)]
pub struct Catalog {
    schemas: Vec<Schema>,
    pub types: Vec<Type>,
    pub tables: Vec<Table>,
    pub foreign_keys: Vec<ForeignKey>,
    pub functions: Vec<Function>,
    #[serde(skip)]
    settings: HashMap<String, SchemaSettings>,
    #[serde(skip)]
    types_by_oid: HashMap<u32, usize>,
}

#[derive(Deserialize)]
struct Schema {
    name: String,
    comment: Option<String>,
}

#[derive(Clone, Copy, Default, Deserialize)]
pub struct SchemaSettings {
    #[serde(default)]
    pub inflect_names: bool,
    pub max_rows: Option<u64>,
    #[serde(default)]
    pub introspection: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Array,
    Enum,
    Composite,
    Table,
    Other,
}

#[derive(Deserialize)]
pub struct Type {
    pub oid: u32,
    pub name: String,
    pub kind: Kind,
    pub element: Option<u32>,
    pub relation: Option<u32>,
    pub schema: String,
    pub usable: bool,
    comment: Option<String>,
    pub labels: Option<Vec<String>>,
    #[serde(skip)]
    pub settings: EnumSettings,
}

#[derive(Default, Deserialize)]
pub struct EnumSettings {
    pub name: Option<String>,
    /// What a label is called in GraphQL.
    #[serde(default)]
    pub mappings: BTreeMap<String, String>,
}

#[derive(Deserialize)]
pub struct Table {
    pub oid: u32,
    pub schema: String,
    pub name: String,
    comment: Option<String>,
    /// By row security, so a reference to it may find nothing.
    pub secured: bool,
    pub selectable: bool,
    pub deletable: bool,
    pub keys: Vec<Key>,
    pub columns: Vec<Column>,
    #[serde(skip)]
    pub settings: TableSettings,
}

#[derive(Clone, Deserialize)]
pub struct Key {
    pub primary: bool,
    pub columns: Vec<String>,
    /// In a comment only, so that nothing makes sure of it.
    #[serde(default)]
    declared: bool,
}

#[derive(Default, Deserialize)]
pub struct TableSettings {
    pub name: Option<String>,
    pub description: Option<String>,
    #[serde(default, rename = "totalCount")]
    pub total_count: Switch,
    #[serde(default)]
    pub aggregate: Switch,
    primary_key_columns: Option<Vec<String>>,
    #[serde(default)]
    foreign_keys: Vec<DeclaredKey>,
    pub max_rows: Option<u64>,
}

#[derive(Default, Deserialize)]
pub struct Switch {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Deserialize)]
struct DeclaredKey {
    local_name: Option<String>,
    local_columns: Vec<String>,
    foreign_name: Option<String>,
    foreign_schema: String,
    foreign_table: String,
    foreign_columns: Vec<String>,
}

#[derive(Deserialize)]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub type_oid: u32,
    /// As it is written in a cast.
    pub sql_type: String,
    pub max_length: Option<i32>,
    pub required: bool,
    /// By the database, always.
    pub filled: bool,
    comment: Option<String>,
    pub selectable: bool,
    pub insertable: bool,
    pub updatable: bool,
    #[serde(skip)]
    pub settings: Naming,
}

#[derive(Default, Deserialize)]
pub struct Naming {
    pub name: Option<String>,
    pub description: Option<String>,
}

#[derive(Deserialize)]
pub struct ForeignKey {
    comment: Option<String>,
    pub from: u32,
    pub from_columns: Vec<String>,
    pub to: u32,
    pub to_columns: Vec<String>,
    #[serde(skip)]
    pub settings: KeyNaming,
}

#[derive(Default, Deserialize)]
pub struct KeyNaming {
    /// What the referenced table calls the rows that refer to it.
    pub local_name: Option<String>,
    /// What a row calls the one it refers to.
    pub foreign_name: Option<String>,
}

#[derive(Deserialize)]
pub struct Function {
    pub schema: String,
    pub name: String,
    comment: Option<String>,
    pub returns: u32,
    pub many: bool,
    pub volatile: bool,
    pub executable: bool,
    pub arguments: Vec<Argument>,
    defaults: usize,
    default_text: Option<String>,
    #[serde(skip)]
    pub settings: Naming,
}

#[derive(Deserialize)]
pub struct Argument {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub type_oid: u32,
    pub sql_type: String,
    #[serde(skip)]
    pub preset: Preset,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub enum Preset {
    #[default]
    None,
    /// There is one, which GraphQL cannot say.
    Unspoken,
    Is(String),
}

impl Catalog {
    /// Read as the current role, from the schemas it may use among `schemas`.
    pub async fn read(db: &mut PgConnection, schemas: &[String]) -> Result<Self, Refusal> {
        let value: Value =
            sqlx::query_scalar(QUERY).persistent(false).bind(schemas).fetch_one(db).await?;
        let mut catalog: Self = serde_json::from_value(value).map_err(Refusal::internal)?;
        catalog.settle()?;
        Ok(catalog)
    }

    /// Reads the comments, and what follows from them.
    fn settle(&mut self) -> Result<(), Refusal> {
        for schema in &self.schemas {
            let settings = directive(&schema.comment)?;
            self.settings.insert(schema.name.clone(), settings);
        }
        for (at, each) in self.types.iter_mut().enumerate() {
            each.settings = directive(&each.comment)?;
            self.types_by_oid.insert(each.oid, at);
        }
        for table in &mut self.tables {
            table.settings = directive(&table.comment)?;
            for column in &mut table.columns {
                column.settings = directive(&column.comment)?;
            }
        }
        for key in &mut self.foreign_keys {
            key.settings = directive(&key.comment)?;
        }
        for function in &mut self.functions {
            function.settings = directive(&function.comment)?;
            function.settle_defaults();
        }
        self.declare_keys();
        Ok(())
    }

    /// Adds what comments declare, such as for views, and drops references the role cannot follow.
    fn declare_keys(&mut self) {
        let mut declared = vec![];
        for table in &mut self.tables {
            let has = |name: &String| table.columns.iter().any(|column| column.name == *name);
            let columns = table.settings.primary_key_columns.take();
            if let Some(columns) = columns.filter(|columns| columns.iter().all(has)) {
                table.keys.push(Key { primary: true, columns, declared: true });
            }
            declared.extend(table.settings.foreign_keys.drain(..).map(|key| (table.oid, key)));
        }
        for (from, key) in declared {
            let to = self.tables.iter().find(|table| {
                (&table.schema, &table.name) == (&key.foreign_schema, &key.foreign_table)
            });
            self.foreign_keys.extend(to.map(|to| ForeignKey {
                comment: None,
                from,
                from_columns: key.local_columns,
                to: to.oid,
                to_columns: key.foreign_columns,
                settings: KeyNaming { local_name: key.local_name, foreign_name: key.foreign_name },
            }));
        }
        let tables = &self.tables;
        let readable = |oid: u32, columns: &[String]| {
            let table = tables.iter().find(|table| table.oid == oid);
            table.is_some_and(|table| {
                columns.iter().all(|name| table.column(name).is_some_and(|c| c.selectable))
            })
        };
        self.foreign_keys.retain(|key| {
            readable(key.from, &key.from_columns) && readable(key.to, &key.to_columns)
        });
    }

    pub fn settings(&self, schema: &str) -> SchemaSettings {
        self.settings.get(schema).copied().unwrap_or_default()
    }

    pub fn is_introspectable(&self) -> bool {
        self.settings.values().any(|settings| settings.introspection)
    }

    /// Whether `schema` is one of those offered.
    pub fn offers(&self, schema: &str) -> bool {
        self.settings.contains_key(schema)
    }

    pub fn type_at(&self, oid: u32) -> Option<&Type> {
        self.types_by_oid.get(&oid).map(|at| &self.types[*at])
    }

    pub fn table_at(&self, oid: u32) -> Option<usize> {
        self.tables.iter().position(|table| table.oid == oid)
    }
}

impl Table {
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|column| column.name == name)
    }

    /// The columns of the primary key; none when there is no key.
    pub fn primary_key(&self) -> impl Iterator<Item = &Column> {
        let key = self.keys.iter().find(|key| key.primary);
        key.into_iter().flat_map(|key| key.columns.iter().filter_map(|name| self.column(name)))
    }

    /// Whether the role may know which row is which.
    pub fn is_identified(&self) -> bool {
        self.primary_key().next().is_some() && self.primary_key().all(|column| column.selectable)
    }

    /// Whether at most one row has the same values in `columns`.
    pub fn is_unique_by(&self, columns: &[String]) -> bool {
        let sure = self.keys.iter().filter(|key| !key.declared);
        let mut sure = sure;
        sure.any(|key| key.columns.iter().all(|name| columns.contains(name)))
    }
}

impl Function {
    /// The defaults that are plain values, as GraphQL writes them. They come as one text, and one with a comma in it
    /// leaves none that can be told apart.
    fn settle_defaults(&mut self) {
        let text = self.default_text.take().unwrap_or_default();
        let texts: Vec<_> = text.split(',').map(str::trim).collect();
        let first = self.arguments.len().saturating_sub(self.defaults);
        if self.defaults == 0 || texts.len() != self.defaults {
            return;
        }
        for (argument, text) in self.arguments[first..].iter_mut().zip(texts) {
            let plain = match argument.sql_type.as_str() {
                _ if text.starts_with("NULL::") => None,
                "smallint" | "integer" => text.parse::<i32>().ok().map(|n| n.to_string()),
                "boolean" => text.parse::<bool>().ok().map(|b| b.to_string()),
                "real" | "double precision" => text.parse::<f64>().ok().map(|n| n.to_string()),
                "text" => text
                    .strip_suffix("::text")
                    .map(|text| format!("\"{}\"", text.trim_matches('\''))),
                _ => None,
            };
            argument.preset = plain.map_or(Preset::Unspoken, Preset::Is);
        }
    }
}

/// The JSON of `@graphql(…)` in a comment.
fn directive<T: Default + DeserializeOwned>(comment: &Option<String>) -> Result<T, Refusal> {
    let text = comment.as_deref().and_then(|comment| comment.split_once("@graphql("));
    let Some((text, _)) = text.and_then(|(_, rest)| rest.rsplit_once(')')) else {
        return Ok(T::default());
    };
    let value = serde_json::from_str::<Value>(text).and_then(serde_json::from_value);
    value.map_err(|error| {
        let message = "Error while loading schema, check comment directives.";
        Refusal::new(format!("{message} {error}"))
    })
}
