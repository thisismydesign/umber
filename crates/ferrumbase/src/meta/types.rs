//! `supabase gen types typescript`: a database described in TypeScript, down to the CLI's own white space.

use std::cmp::Ordering;
use std::fmt::Write;

use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::views::{View, Views};

const CATALOG: &str = include_str!("types.sql");
/// `Tables<…>` and the like, which are the same for every database.
const HELPERS: &str = include_str!("helpers.txt");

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

pub async fn typescript(db: &mut PgConnection, options: &Options) -> Result<String, sqlx::Error> {
    let sqlx::types::Json(catalog): sqlx::types::Json<Catalog> = sqlx::query_scalar(CATALOG)
        .bind(&options.schemas)
        .bind(&options.without)
        .fetch_one(db)
        .await?;
    Ok(catalog.typescript(options))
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

struct Relationship<'a> {
    name: &'a str,
    from: End,
    to: End,
    unique: bool,
}

impl Function {
    fn takes(&self) -> Vec<&Argument> {
        self.arguments.iter().filter(|each| matches!(each.mode, 'i' | 'b' | 'v')).collect()
    }

    /// The one argument, when there is one.
    fn sole(&self) -> Option<&Argument> {
        match self.takes()[..] {
            [argument] => Some(argument),
            _ => None,
        }
    }
}

const JSON: [u32; 2] = [114, 3802];
const TEXT: u32 = 25;

impl Catalog {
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

    fn typescript(mut self, options: &Options) -> String {
        let views = std::mem::take(&mut self.views);
        let views = Views::new(&views);
        for relation in &mut self.relations {
            for column in &mut relation.columns {
                column.nullable &= !views.is_firm(relation.id, column.number);
            }
        }
        self.settle();
        let relationships = self.relationships(&views);
        let internal = options.postgrest.as_ref().map_or_else(String::new, |version| {
            format!(
                "// Allows to automatically instantiate createClient with right options
  // instead of createClient<Database, {{ PostgrestVersion: 'XX' }}>(URL, KEY)
  __InternalSupabase: {{
    PostgrestVersion: '{version}'
  }}"
            )
        });
        let public = self.schemas.iter().find(|each| *each == "public");
        let default = public.or(self.schemas.first()).map_or("public", |each| each);
        let schemas: Vec<_> = self
            .schemas
            .iter()
            .map(|schema| self.schema(schema, &relationships, options.one_to_one))
            .collect();
        let constants: Vec<_> = self
            .schemas
            .iter()
            .map(|schema| {
                let enums: Vec<_> = self
                    .enums(schema)
                    .map(|each| format!("{}: [{}]", quote(&each.name), quoted(&each.labels, ", ")))
                    .collect();
                format!(
                    "{}: {{
          Enums: {{
            {}
          }}
        }}",
                    quote(schema),
                    enums.join(",")
                )
            })
            .collect();
        format!(
            "
export type Json = string | number | boolean | null | {{ [key: string]: Json | undefined }} | Json[]

export type Database = {{
  {internal}
  {}
}}

{}export const Constants = {{
  {}
}} as const
",
            schemas.join(","),
            HELPERS.replace("DEFAULT", &quote(default)),
            constants.join(",")
        )
    }

    fn enums(&self, schema: &str) -> impl Iterator<Item = &PgType> {
        self.types.iter().filter(move |each| each.schema == schema && !each.labels.is_empty())
    }

    fn schema(&self, schema: &str, relationships: &[Relationship], one_to_one: bool) -> String {
        let functions: Vec<_> = self
            .functions
            .iter()
            .filter(|each| each.schema == schema && self.is_callable(each))
            .collect();
        let here = |views: bool| {
            let here = self.relations.iter().filter(move |each| {
                each.schema == schema && matches!(each.kind, 'v' | 'm') == views
            });
            here.map(|each| self.relation(each, &functions, relationships, one_to_one)).collect()
        };
        let enums = self
            .enums(schema)
            .map(|each| format!("{}: {}", quote(&each.name), quoted(&each.labels, "|")));
        let composites = self
            .types
            .iter()
            .filter(|each| each.schema == schema && !each.attributes.is_empty())
            .map(|each| {
                let attributes = each.attributes.iter().map(|attribute| {
                    let type_ = or_null(self.type_of(attribute.type_), true);
                    format!("{}: {type_}", quote(&attribute.name))
                });
                format!(
                    "{}: {{
                        {}
                      }}",
                    quote(&each.name),
                    joined(attributes)
                )
            });
        format!(
            "{}: {{
          Tables: {{
            {}
          }}
          Views: {{
            {}
          }}
          Functions: {{
            {}
          }}
          Enums: {{
            {}
          }}
          CompositeTypes: {{
            {}
          }}
        }}",
            quote(schema),
            or_never(here(false), ","),
            or_never(here(true), ","),
            or_never(self.functions(schema, &functions), ",\n"),
            or_never(enums.collect(), ","),
            or_never(composites.collect(), ","),
        )
    }

    fn relation(
        &self,
        relation: &Relation,
        functions: &[&Function],
        relationships: &[Relationship],
        one_to_one: bool,
    ) -> String {
        let computed = self.computed(relation, functions);
        let row = relation.columns.iter().map(|each| self.column(each, "", each.nullable));
        let row = row.chain(computed.iter().map(|each| {
            let type_ = or_null(self.returned(each), true);
            format!("{}: {type_}", quote(&each.name))
        }));
        let names: Vec<_> = computed.iter().map(|each| quote(&each.name)).collect();
        let names = if names.is_empty() { "never".into() } else { names.join(" | ") };
        let written = |optional: &dyn Fn(&Column) -> bool| {
            joined(relation.columns.iter().map(|each| match each {
                each if each.computed => format!("{}?: never", quote(&each.name)),
                each => self.column(each, if optional(each) { "?" } else { "" }, each.nullable),
            }))
        };
        let through = || {
            joined(relation.columns.iter().map(|each| match each.writable {
                true => self.column(each, "?", true),
                false => format!("{}?: never", quote(&each.name)),
            }))
        };
        let writes = match relation.kind {
            'v' | 'm' => {
                let mut writes = String::new();
                for (what, can) in [("Insert", relation.insertable), ("Update", relation.updatable)]
                {
                    if can {
                        let _ = write!(
                            writes,
                            "{what}: {{
                           {}
                         }}
                        ",
                            through()
                        );
                    }
                }
                writes
            }
            _ => format!(
                "Insert: {{
                    {}
                  }}
                  Update: {{
                    {}
                  }}
                  ",
                written(&|column| column.nullable || column.filled),
                written(&|_| true)
            ),
        };
        let relationships = relationships.iter().filter(|each| {
            each.from.schema == relation.schema
                && each.from.name == relation.name
                && each.to.schema == relation.schema
        });
        let relationships = relationships.map(|each| {
            let columns = |end: &End| Value::from_iter(end.columns.iter().map(|(_, name)| &**name));
            let unique = match one_to_one {
                true => format!("\nisOneToOne: {}", each.unique),
                false => String::new(),
            };
            format!(
                "{{
      foreignKeyName: {}
      columns: {}{unique}
      referencedRelation: {}
      referencedColumns: {}
    }}",
                quote(each.name),
                columns(&each.from),
                quote(&each.to.name),
                columns(&each.to)
            )
        });
        format!(
            "{}: {{
                  Row: {{
                    {}
                  }}
                  ComputedFields: {names}
                  {writes}Relationships: [
                    {}
                  ]
                }}",
            quote(&relation.name),
            joined(row),
            joined(relationships)
        )
    }

    fn column(&self, column: &Column, optional: &str, nullable: bool) -> String {
        let type_ = or_null(self.type_named(&column.type_, &column.type_schema), nullable);
        format!("{}{optional}: {type_}", quote(&column.name))
    }

    /// Functions that can be selected like columns of `relation`. A real column of the same name comes first.
    fn computed<'a>(&self, relation: &Relation, functions: &[&'a Function]) -> Vec<&'a Function> {
        let mut computed: Vec<&Function> = vec![];
        for function in functions {
            let takes = function.sole().and_then(|argument| self.row_type(argument.type_));
            let taken = relation.columns.iter().any(|column| column.name == function.name)
                || computed.iter().any(|each| each.name == function.name);
            if takes.is_some_and(|takes| takes.relation == Some(relation.id)) && !taken {
                computed.push(function);
            }
        }
        computed
    }

    /// Whether PostgREST has a way to call it: arguments need names, but for one that takes the whole body, or a row.
    fn is_callable(&self, function: &Function) -> bool {
        let takes = function.takes();
        let whole = |argument: &Argument| JSON.contains(&argument.type_) || argument.type_ == TEXT;
        takes.iter().all(|each| !each.name.is_empty() || each.optional && whole(each))
            || function
                .sole()
                .is_some_and(|sole| whole(sole) || self.row_type(sole.type_).is_some())
    }

    fn functions(&self, schema: &str, functions: &[&Function]) -> Vec<String> {
        let mut written = vec![];
        for named in functions.chunk_by(|a, b| a.name == b.name) {
            let mut named = named.to_vec();
            named.sort_by(|a, b| collate(&a.takes, &b.takes).then(collate(&a.returns, &b.returns)));
            let signatures: Vec<_> =
                named.iter().map(|each| self.signature(schema, each, &named)).collect();
            written.push(format!("{}:\n{}", quote(&named[0].name), signatures.join(" |\n")));
        }
        written
    }

    fn signature(&self, schema: &str, function: &Function, named: &[&Function]) -> String {
        let takes = function.takes();
        let arguments = if takes.is_empty() {
            "Record<PropertyKey, never>".into()
        } else {
            let arguments = takes.iter().map(|each| {
                let optional = if each.optional { "?" } else { "" };
                format!("{}{optional}: {}", quote(&each.name), self.argument(each))
            });
            format!("{{ {} }}", joined(arguments))
        };
        let name = format!("{schema}.{}", function.name);
        let of_row = function.sole().filter(|sole| sole.name.is_empty());
        let of_row = of_row.is_some_and(|sole| self.row_type(sole.type_).is_some());
        let of_row = of_row.then(|| {
            format!(
                "the function {name} with parameter or with a single unnamed json/jsonb parameter, but no matches were found in the schema cache"
            )
        });
        let error = self.conflict(&name, function, named).or(of_row);
        // Its name when it is a row of something, whose columns can then be selected.
        let to = function.relation.and_then(|_| self.type_(function.return_type));
        let from = match &function.arguments[..] {
            [argument] => self.row_type(argument.type_),
            _ => None,
        };
        let one = function.rows <= 1.0 || from.is_some() && !function.many;
        let options = to.map_or_else(String::new, |to| {
            format!(
                "SetofOptions: {{
        from: {}
        to: {}
        isOneToOne: {one}
        isSetofReturn: {}
      }}",
                quote(from.map_or("*", |from| &from.format)),
                quote(&to.name),
                function.many
            )
        });
        let list = error.is_none() && function.many && !(to.is_some() && one);
        let returns = match error {
            Some(error) => format!("{{ error: true }} & {}", quote(&error)),
            None => self.returned(function),
        };
        let list = if list { "[]" } else { "" };
        format!(
            "{{ Args: {arguments}; Returns: {returns}{list}
                          {options} }}"
        )
    }

    /// PostgREST fills a row's missing columns with nulls, and takes no computed ones.
    fn argument(&self, argument: &Argument) -> String {
        let type_ = self.type_of(argument.type_);
        let relation = type_.strip_suffix("['Row']").filter(|_| !argument.name.is_empty());
        match relation {
            Some(relation) => format!("Omit<{type_}, {relation}['ComputedFields']>"),
            None => type_,
        }
    }

    fn returned(&self, function: &Function) -> String {
        let table: Vec<_> = function.arguments.iter().filter(|each| each.mode == 't').collect();
        if !table.is_empty() {
            let columns = table
                .iter()
                .map(|each| format!("{}: {}", quote(&each.name), self.type_of(each.type_)));
            return format!(
                "{{
              {}
            }}",
                joined(columns)
            );
        }
        let relation = self
            .relations
            .iter()
            .find(|each| Some(each.id) == function.relation && each.schema == function.schema);
        match relation {
            Some(relation) => {
                let columns = relation.columns.iter();
                let columns: Vec<_> =
                    columns.map(|each| self.column(each, "", each.nullable)).collect();
                format!(
                    "{{
              {}
            }}",
                    columns.join(",\n")
                )
            }
            None => self.type_of(function.return_type),
        }
    }

    /// Why PostgREST could not tell which of several functions is meant.
    fn conflict(&self, name: &str, function: &Function, named: &[&Function]) -> Option<String> {
        let type_name = |id| self.type_(id).map_or("unknown", |each| &each.name);
        let mut others = named.iter().filter(|each| each.id != function.id);
        let between = if function.takes().is_empty() {
            let other = others.find(|each| {
                each.sole().is_some_and(|sole| sole.name.is_empty() && sole.optional)
            })?;
            format!("{name}(), {name}( => {})", type_name(other.return_type))
        } else {
            let sole = function.sole().filter(|sole| !sole.name.is_empty())?;
            let others = others.filter_map(|each| each.sole());
            let mut all: Vec<_> = others
                .filter(|other| other.name == sole.name && other.type_ != sole.type_)
                .collect();
            if all.is_empty() {
                return None;
            }
            all.push(sole);
            all.sort_by_key(|each| each.type_);
            let all = all
                .iter()
                .map(|each| format!("{name}({} => {})", each.name, type_name(each.type_)));
            all.collect::<Vec<_>>().join(", ")
        };
        Some(format!(
            "Could not choose the best candidate function between: {between}. Try renaming the parameters or the function itself in the database so function overloading can be resolved"
        ))
    }

    fn type_of(&self, id: u32) -> String {
        let type_ = self.type_(id);
        type_.map_or_else(|| "unknown".into(), |each| self.type_named(&each.name, &each.schema))
    }

    fn type_named(&self, name: &str, schema: &str) -> String {
        let known = match name {
            "bool" => "boolean",
            "int2" | "int4" | "int8" | "float4" | "float8" | "numeric" => "number",
            "bytea" | "bpchar" | "varchar" | "date" | "text" | "citext" | "time" | "timetz"
            | "timestamp" | "timestamptz" | "uuid" | "vector" | "interval" => "string",
            "json" | "jsonb" => "Json",
            "void" => "undefined",
            "record" => "Record<string, unknown>",
            _ => "",
        };
        if !known.is_empty() {
            return known.into();
        }
        if let Some(item) = name.strip_prefix('_') {
            return format!("({})[]", self.type_named(item, schema));
        }
        let shown = |schema: &String| self.schemas.contains(schema);
        let known = |is: fn(&PgType) -> bool| {
            let mut named = self.types.iter().filter(|each| each.name == name && is(each));
            let first = named.clone().next();
            named.find(|each| each.schema == schema).or(first)
        };
        if let Some(found) = known(|each| !each.labels.is_empty()) {
            return match shown(&found.schema) {
                true => entry(&found.schema, "Enums", name),
                false => quoted(&found.labels, "|"),
            };
        }
        if let Some(found) = known(|each| !each.attributes.is_empty()) {
            return match shown(&found.schema) {
                true => entry(&found.schema, "CompositeTypes", name),
                false => "unknown".into(),
            };
        }
        let relation = ['r', 'f', 'v', 'm'].into_iter().flat_map(|kind| {
            self.relations.iter().filter(move |each| each.kind == kind && each.name == name)
        });
        let first = relation.clone().next();
        let found = relation.clone().find(|each| each.schema == schema).or(first);
        match found.filter(|found| shown(&found.schema)) {
            Some(found) => {
                let kind = if matches!(found.kind, 'v' | 'm') { "Views" } else { "Tables" };
                format!("{}['Row']", entry(&found.schema, kind, name))
            }
            None => "unknown".into(),
        }
    }

    /// Foreign keys, and the same between the views that show their columns.
    fn relationships<'a>(&'a self, views: &Views) -> Vec<Relationship<'a>> {
        let mut all = vec![];
        for key in &self.foreign_keys {
            let ends = |end: &End| {
                let through = views.all.iter().flat_map(|(view, origins)| {
                    let columns = end.columns.iter().map(|(column, _)| {
                        let shows = origins
                            .iter()
                            .filter(|(_, table, origin)| *table == end.id && origin == column);
                        shows.map(|(shown, _, _)| *shown).collect::<Vec<_>>()
                    });
                    product(columns).into_iter().map(|columns| End {
                        id: view.id,
                        schema: view.schema.clone(),
                        name: view.name.clone(),
                        columns: columns
                            .into_iter()
                            .map(|column| (column, view.columns[&column].clone()))
                            .collect(),
                    })
                });
                std::iter::once(end.clone()).chain(through).collect::<Vec<_>>()
            };
            let to = ends(&key.to);
            for from in ends(&key.from) {
                all.extend(to.iter().map(|to| Relationship {
                    name: &key.name,
                    from: from.clone(),
                    to: to.clone(),
                    unique: key.unique,
                }));
            }
        }
        let text = |end: &End| {
            json!(end.columns.iter().map(|(_, name)| name).collect::<Vec<_>>()).to_string()
        };
        all.sort_by(|a, b| {
            collate(a.name, b.name)
                .then_with(|| collate(&a.to.name, &b.to.name))
                .then_with(|| collate(&text(&a.to), &text(&b.to)))
                .then_with(|| collate(&text(&a.from), &text(&b.from)))
        });
        all
    }
}

/// Every way to take one of each.
fn product(lists: impl Iterator<Item = Vec<i16>>) -> Vec<Vec<i16>> {
    lists.fold(vec![vec![]], |ways, list| {
        let longer = ways.iter().flat_map(|way| {
            list.iter().map(|each| way.iter().chain([each]).copied().collect::<Vec<_>>())
        });
        longer.collect()
    })
}

fn entry(schema: &str, kind: &str, name: &str) -> String {
    format!("Database[{}]['{kind}'][{}]", quote(schema), quote(name))
}

fn quote(text: &str) -> String {
    Value::from(text).to_string()
}

fn quoted(texts: &[String], between: &str) -> String {
    texts.iter().map(|each| quote(each)).collect::<Vec<_>>().join(between)
}

fn joined(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(",")
}

fn or_never(items: Vec<String>, between: &str) -> String {
    if items.is_empty() { "[_ in never]: never".into() } else { items.join(between) }
}

/// `Json` and `unknown` hold null by themselves.
fn or_null(type_: String, nullable: bool) -> String {
    match (&*type_, nullable) {
        ("Json", false) => "NonNullable<Json>".into(),
        ("unknown", _) | (_, false) => type_,
        _ => format!("{type_} | null"),
    }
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
