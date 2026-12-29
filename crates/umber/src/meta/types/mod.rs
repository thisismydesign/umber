//! A database described in the languages of `supabase gen types`, down to the white space.

mod go;
mod python;
mod swift;
mod typescript;
mod views;

use std::cmp::Ordering;

use serde::Deserialize;
use serde_json::Value;
use sqlx::PgConnection;

use views::{View, Views};

const CATALOG: &str = include_str!("catalog.sql");

/// What types can be written in.
#[derive(Clone, Copy, Debug)]
pub enum Language {
    TypeScript,
    Go,
    Python,
    /// With this access control on everything.
    Swift(&'static str),
}

impl Language {
    pub const SWIFT: Self = Self::Swift(ACCESS[0]);

    /// The one called `name`, as `--lang` has it.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "typescript" => Self::TypeScript,
            "go" => Self::Go,
            "python" => Self::Python,
            "swift" => Self::SWIFT,
            _ => return None,
        })
    }

    /// With this access control, where the language is Swift.
    ///
    /// # Errors
    ///
    /// Swift knows no such access control.
    pub fn with_access(self, control: &str) -> Result<Self, String> {
        let Self::Swift(_) = self else { return Ok(self) };
        let known = ACCESS.into_iter().find(|each| *each == control).ok_or_else(|| {
            let known = ACCESS.map(quote).join(", ");
            format!(
                "Option \"swift-access-control\" of language \"swift\" expects one of {known}, got {}.",
                quote(control)
            )
        })?;
        Ok(Self::Swift(known))
    }
}

const ACCESS: [&str; 4] = ["internal", "public", "private", "package"];

/// What to describe, and how.
#[derive(Default)]
pub struct Options {
    /// Every schema but PostgreSQL's own when empty.
    pub schemas: Vec<String>,
    pub without: Vec<String>,
    /// Says of each relationship whether it leads to one row or to several.
    pub one_to_one: bool,
    /// Has supabase-js pick the options that go with this version of PostgREST.
    pub postgrest: Option<String>,
}

pub async fn write(
    db: &mut PgConnection,
    language: Language,
    options: &Options,
) -> Result<String, sqlx::Error> {
    let sqlx::types::Json(mut catalog): sqlx::types::Json<Catalog> = sqlx::query_scalar(CATALOG)
        .bind(&options.schemas)
        .bind(&options.without)
        .fetch_one(db)
        .await?;
    let views = std::mem::take(&mut catalog.views);
    let views = Views::new(&views);
    // Swift is written by postgres-meta alone, which does not look into views.
    if !matches!(language, Language::Swift(_)) {
        catalog.firm(&views);
    }
    catalog.settle();
    Ok(match language {
        Language::TypeScript => catalog.typescript(&views, options),
        Language::Go => catalog.go(),
        Language::Python => catalog.python(),
        Language::Swift(access) => catalog.swift(access),
    })
}

#[derive(Deserialize)]
struct Catalog {
    schemas: Vec<String>,
    relations: Vec<Relation>,
    types: Vec<PgType>,
    functions: Vec<Function>,
    foreign_keys: Vec<ForeignKey>,
    views: Vec<View>,
}

#[derive(Deserialize)]
struct Relation {
    id: u32,
    schema: String,
    name: String,
    /// As `pg_class.relkind`; a partitioned table counts as a table.
    kind: char,
    insertable: bool,
    updatable: bool,
    columns: Vec<Column>,
}

#[derive(Deserialize)]
struct Column {
    number: i16,
    name: String,
    /// Below any domain.
    #[serde(rename = "type")]
    type_: String,
    type_schema: String,
    nullable: bool,
    /// Never null, says a comment on it.
    promised: bool,
    identity: bool,
    /// By a default, when a row does not say.
    filled: bool,
    /// By nobody but the database.
    computed: bool,
    writable: bool,
}

#[derive(Deserialize)]
struct PgType {
    id: u32,
    schema: String,
    name: String,
    format: String,
    relation: Option<u32>,
    labels: Vec<String>,
    attributes: Vec<Attribute>,
}

#[derive(Deserialize)]
struct Attribute {
    name: String,
    #[serde(rename = "type")]
    type_: u32,
}

#[derive(Deserialize)]
struct Function {
    id: u32,
    schema: String,
    name: String,
    takes: String,
    identity: String,
    returns: String,
    return_type: u32,
    relation: Option<u32>,
    many: bool,
    rows: f64,
    arguments: Vec<Argument>,
}

#[derive(Deserialize)]
struct Argument {
    mode: char,
    name: String,
    #[serde(rename = "type")]
    type_: u32,
    optional: bool,
}

#[derive(Deserialize)]
struct ForeignKey {
    name: String,
    from: End,
    to: End,
    unique: bool,
}

/// One side of a foreign key.
#[derive(Clone, Deserialize)]
struct End {
    id: u32,
    schema: String,
    name: String,
    columns: Vec<(i16, String)>,
}
impl Catalog {
    /// Has columns of views that cannot be null as such.
    fn firm(&mut self, views: &Views) {
        for relation in &mut self.relations {
            for column in &mut relation.columns {
                let is_firm = column.promised || views.is_firm(relation.id, column.number);
                column.nullable &= !is_firm;
            }
        }
    }

    /// In the order everything is written in.
    fn settle(&mut self) {
        self.schemas.sort_by(|a, b| collate(a, b));
        self.relations.sort_by(|a, b| {
            collate(&a.schema, &b.schema).then(collate(&a.name, &b.name)).then(a.id.cmp(&b.id))
        });
        for relation in &mut self.relations {
            relation.columns.sort_by(|a, b| collate(&a.name, &b.name));
        }
        self.types.sort_by(|a, b| {
            collate(&a.schema, &b.schema).then(collate(&a.name, &b.name)).then(a.id.cmp(&b.id))
        });
        self.functions.sort_by(|a, b| {
            collate(&a.name, &b.name).then(collate(&a.identity, &b.identity)).then(a.id.cmp(&b.id))
        });
        for function in &mut self.functions {
            function.arguments.sort_by(|a, b| collate(&a.name, &b.name));
        }
    }

    fn type_(&self, id: u32) -> Option<&PgType> {
        self.types.iter().find(|each| each.id == id)
    }

    /// The table, view or composite type a type is a row of.
    fn row_type(&self, id: u32) -> Option<&PgType> {
        self.type_(id).filter(|each| each.relation.is_some())
    }
    /// The relations of these kinds that are in a schema to be told of.
    fn shown(&self, kinds: &'static [char]) -> impl Iterator<Item = &Relation> {
        self.relations
            .iter()
            .filter(|each| kinds.contains(&each.kind) && self.schemas.contains(&each.schema))
    }

    fn composites(&self) -> impl Iterator<Item = &PgType> {
        self.types
            .iter()
            .filter(|each| !each.attributes.is_empty() && self.schemas.contains(&each.schema))
    }
}

/// Whether a value for this column can be left out.
fn is_optional(column: &Column, operation: &str) -> bool {
    column.nullable || operation == "Update" || operation == "Insert" && column.filled
}

/// `pokemon_center` as `PokemonCenter`.
fn pascal(name: &str) -> String {
    let words = name.split(|c: char| !c.is_ascii_alphanumeric());
    words
        .filter_map(|word| {
            let first = word.get(..1)?;
            Some(first.to_ascii_uppercase() + &word[1..])
        })
        .collect()
}

fn quote(text: &str) -> String {
    Value::from(text).to_string()
}
/// The order `Intl.Collator("en")` puts names in, as far as they are ASCII; what is not comes after.
fn collate(a: &str, b: &str) -> Ordering {
    const MARKS: &str = "\t\n\u{b}\u{c}\r _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789";
    let place = |c: char| match MARKS.find(c) {
        Some(place) => place as u32,
        None => 100 + u32::from(c.to_ascii_lowercase()),
    };
    a.chars().map(place).cmp(b.chars().map(place)).then_with(|| {
        // Small letters before large ones.
        let large = |c: char| c.is_ascii_uppercase();
        a.chars().map(large).cmp(b.chars().map(large))
    })
}
