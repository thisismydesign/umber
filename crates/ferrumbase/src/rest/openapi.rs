//! The exposed schema in OpenAPI 2, word for word as PostgREST puts it, since agents and generators read it.

use postrust_core::schema_cache::Cardinality;
use postrust_core::{QualifiedIdentifier, Relationship};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::PgConnection;

use super::schema::Schema;

const RELATIONS: &str = include_str!("relations.sql");
const FUNCTIONS: &str = include_str!("functions.sql");
/// The version whose document this is.
const POSTGREST: &str = "16.5";

const JSON: [&str; 3] = [
    "application/json",
    "application/vnd.pgrst.object+json;nulls=stripped",
    "application/vnd.pgrst.object+json",
];
const TABLE: [&str; 4] = [JSON[0], JSON[1], JSON[2], "text/csv"];

#[derive(Deserialize)]
struct Relation {
    name: String,
    comment: Option<String>,
    writable: bool,
    columns: Vec<Column>,
}

#[derive(Deserialize)]
struct Column {
    name: String,
    comment: Option<String>,
    required: bool,
    #[serde(rename = "type")]
    kind: String,
    max_length: Option<i32>,
    default: Option<String>,
    choices: Vec<String>,
}

#[derive(Deserialize)]
struct Function {
    name: String,
    comment: Option<String>,
    volatile: bool,
    parameters: Vec<Parameter>,
}

#[derive(Deserialize)]
struct Parameter {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    required: bool,
    variadic: bool,
}

/// What `db`'s role may reach of the default schema.
pub async fn describe(
    db: &mut PgConnection,
    schema: &Schema,
    public_url: &str,
) -> Result<Value, sqlx::Error> {
    let name = schema.config.default_schema();
    // Names from outside it are spelled out, so a default reads the same whoever asks.
    sqlx::query("select pg_catalog.set_config('search_path', '', true)").execute(&mut *db).await?;
    let comment: Option<String> = sqlx::query_scalar(
        "select obj_description(oid, 'pg_namespace') from pg_catalog.pg_namespace where nspname = $1",
    )
    .bind(name)
    .fetch_one(&mut *db)
    .await?;
    let relations: Vec<sqlx::types::Json<Relation>> =
        sqlx::query_scalar(RELATIONS).bind(name).fetch_all(&mut *db).await?;
    sqlx::query("select pg_catalog.set_config('search_path', $1, true)")
        .bind(name)
        .execute(&mut *db)
        .await?;
    let functions: Vec<sqlx::types::Json<Function>> =
        sqlx::query_scalar(FUNCTIONS).bind(name).fetch_all(db).await?;

    let mut paths = Map::new();
    let mut definitions = Map::new();
    let mut parameters = shared_parameters();
    paths.insert("/".into(), introspection());
    for sqlx::types::Json(relation) in &relations {
        definitions.insert(relation.name.clone(), definition(relation, schema));
        parameters.extend(parameters_of(relation));
        paths.insert(format!("/{}", relation.name), operations(relation));
    }
    for sqlx::types::Json(function) in &functions {
        paths.insert(format!("/rpc/{}", function.name), calls(function));
    }

    let (title, description) = summary(comment.as_deref().unwrap_or("PostgREST API"));
    let (scheme, host) = public_url.split_once("://").unwrap_or_default();
    Ok(json!({
        "swagger": "2.0",
        "info": { "title": title, "description": description, "version": POSTGREST },
        "host": host,
        "basePath": "/rest/v1",
        "schemes": [scheme],
        "consumes": TABLE,
        "produces": TABLE,
        "externalDocs": {
            "description": "PostgREST Documentation",
            "url": "https://postgrest.org/en/v16/references/api.html",
        },
        "paths": paths,
        "definitions": definitions,
        "parameters": parameters,
    }))
}

/// A comment's first line, and the rest.
fn summary(comment: &str) -> (&str, &str) {
    let (first, rest) = comment.split_once('\n').unwrap_or((comment, ""));
    (first, rest.trim_start_matches('\n'))
}

fn introspection() -> Value {
    json!({ "get": {
        "tags": ["Introspection"],
        "summary": "OpenAPI description (this document)",
        "produces": ["application/openapi+json", "application/json"],
        "responses": { "200": { "description": "OK" } },
    } })
}

fn shared_parameters() -> Map<String, Value> {
    let parameter = |name: &str, place: &str, description: &str| {
        json!({
            "name": name, "in": place, "description": description,
            "required": false, "type": "string",
        })
    };
    let prefer = |choices: &[&str]| {
        let mut prefer = parameter("Prefer", "header", "Preference");
        if !choices.is_empty() {
            prefer["enum"] = json!(choices);
        }
        prefer
    };
    let paging = "Limiting and Pagination";
    let mut unit = parameter("Range-Unit", "header", paging);
    unit["default"] = json!("items");
    let returns = ["return=representation", "return=minimal", "return=none"];
    let resolutions = ["resolution=ignore-duplicates", "resolution=merge-duplicates"];
    let all = [
        ("preferParams", prefer(&[])),
        ("preferReturn", prefer(&returns)),
        ("preferCount", prefer(&["count=none"])),
        ("preferPost", prefer(&[&returns[..], &resolutions].concat())),
        ("select", parameter("select", "query", "Filtering Columns")),
        ("on_conflict", parameter("on_conflict", "query", "On Conflict")),
        ("order", parameter("order", "query", "Ordering")),
        ("range", parameter("Range", "header", paging)),
        ("rangeUnit", unit),
        ("offset", parameter("offset", "query", paging)),
        ("limit", parameter("limit", "query", paging)),
    ];
    all.into_iter().map(|(name, parameter)| (name.to_owned(), parameter)).collect()
}

fn refer(name: &str) -> Value {
    json!({ "$ref": format!("#/parameters/{name}") })
}

fn parameters_of(relation: &Relation) -> impl Iterator<Item = (String, Value)> {
    let table = &relation.name;
    let body = json!({
        "name": table, "description": table, "in": "body", "required": false,
        "schema": { "$ref": format!("#/definitions/{table}") },
    });
    let filters = relation.columns.iter().map(move |column| {
        let mut filter =
            json!({ "name": column.name, "in": "query", "required": false, "type": "string" });
        if let Some(comment) = &column.comment {
            filter["description"] = json!(comment);
        }
        (format!("rowFilter.{table}.{}", column.name), filter)
    });
    std::iter::once((format!("body.{table}"), body)).chain(filters)
}

fn operations(relation: &Relation) -> Value {
    let table = &relation.name;
    let filters: Vec<Value> = relation
        .columns
        .iter()
        .map(|column| refer(&format!("rowFilter.{table}.{}", column.name)))
        .collect();
    let body = refer(&format!("body.{table}"));
    let operation = |parameters: Vec<Value>, responses: Value| {
        let mut operation =
            json!({ "tags": [table], "parameters": parameters, "responses": responses });
        explain(&mut operation, relation.comment.as_deref());
        operation
    };
    let with =
        |rest: &[&str]| [filters.clone(), rest.iter().map(|name| refer(name)).collect()].concat();
    let done = json!({ "204": { "description": "No Content" } });

    let reading =
        with(&["select", "order", "range", "rangeUnit", "offset", "limit", "preferCount"]);
    let rows = json!({ "type": "array", "items": { "$ref": format!("#/definitions/{table}") } });
    let mut operations = json!({ "get": operation(reading, json!({
        "200": { "description": "OK", "schema": rows },
        "206": { "description": "Partial Content" },
    })) });
    // PostgREST lists every kind of write where there is any.
    if relation.writable {
        let parameters = vec![body.clone(), refer("select"), refer("preferPost")];
        operations["post"] = operation(parameters, json!({ "201": { "description": "Created" } }));
        let parameters = [filters.clone(), vec![body, refer("preferReturn")]].concat();
        operations["patch"] = operation(parameters, done.clone());
        operations["delete"] = operation(with(&["preferReturn"]), done);
    }
    operations
}

fn explain(operation: &mut Value, comment: Option<&str>) {
    if let Some(comment) = comment {
        let (first, rest) = summary(comment);
        operation["summary"] = json!(first);
        if !rest.is_empty() {
            operation["description"] = json!(rest);
        }
    }
}

fn definition(relation: &Relation, schema: &Schema) -> Value {
    let table = QualifiedIdentifier::new(schema.config.default_schema(), &relation.name);
    let keys = schema.cache.get_table(&table).map_or(&[][..], |table| &table.pk_cols[..]);
    let foreign = foreign_keys(schema, &table);

    let properties = relation.columns.iter().map(|column| {
        let mut property = shape(&column.kind);
        if let Some(default) = default(&column.kind, column.default.as_deref()) {
            property["default"] = default;
        }
        if let Some(length) = column.max_length {
            property["maxLength"] = json!(length);
        }
        if !column.choices.is_empty() {
            property["enum"] = json!(column.choices);
        }
        let mut notes = vec![];
        if keys.contains(&column.name) {
            notes.push("This is a Primary Key.<pk/>".to_owned());
        }
        if let Some((_, table, target)) = foreign.iter().find(|(from, ..)| *from == column.name) {
            notes.push(format!(
                "This is a Foreign Key to `{table}.{target}`.<fk table='{table}' column='{target}'/>"
            ));
        }
        let notes = (!notes.is_empty()).then(|| format!("Note:\n{}", notes.join("\n")));
        let parts: Vec<String> = column.comment.clone().into_iter().chain(notes).collect();
        if !parts.is_empty() {
            property["description"] = json!(parts.join("\n\n"));
        }
        (column.name.clone(), property)
    });
    let mut definition = json!({ "type": "object" });
    let properties: Map<String, Value> = properties.collect();
    if !properties.is_empty() {
        definition["properties"] = properties.into();
    }
    if let Some(comment) = &relation.comment {
        definition["description"] = json!(comment);
    }
    let columns = relation.columns.iter();
    let required: Vec<_> = columns.filter(|c| c.required).map(|c| &c.name).collect();
    if !required.is_empty() {
        definition["required"] = json!(required);
    }
    definition
}

/// Column, table and column there, for each column that points at one row on its own.
///
/// PostgREST has no word of a key to another schema, which need not be exposed, nor of one that a computed
/// relationship named after its table stands in for.
fn foreign_keys<'a>(
    schema: &'a Schema,
    table: &QualifiedIdentifier,
) -> Vec<(&'a str, &'a str, &'a str)> {
    let all = schema.cache.get_relationships(table, &table.schema).map_or(&[][..], |all| &all[..]);
    let replaced = |target: &QualifiedIdentifier| {
        all.iter()
            .any(|one| matches!(one, Relationship::Computed { function, .. } if function == target))
    };
    let mut keys: Vec<_> = all
        .iter()
        .filter_map(|one| {
            let Relationship::ForeignKey {
                foreign_table, cardinality, foreign_table_is_view, ..
            } = one
            else {
                return None;
            };
            let (Cardinality::M2O { columns, .. }
            | Cardinality::O2O { columns, is_parent: false, .. }) = cardinality
            else {
                return None;
            };
            let [(from, to)] = &columns[..] else { return None };
            let told = foreign_table.schema == table.schema && !replaced(foreign_table);
            told.then_some((foreign_table_is_view, &foreign_table.name[..], &from[..], &to[..]))
        })
        .collect();
    // Of several, the one listed first is told: a table before a view over it, then by name.
    keys.sort();
    keys.into_iter().map(|(_, target, from, to)| (from, target, to)).collect()
}

/// The JSON type a value has; JSON columns may hold any.
fn json_type(kind: &str) -> Option<&'static str> {
    match kind {
        "json" | "jsonb" => None,
        "boolean" => Some("boolean"),
        "smallint" | "integer" | "bigint" => Some("integer"),
        "numeric" | "real" | "double precision" => Some("number"),
        kind if kind.ends_with("[]") => Some("array"),
        _ => Some("string"),
    }
}

fn format(kind: &str) -> &str {
    match kind {
        "smallint" | "integer" => "int32",
        "bigint" => "int64",
        kind => kind,
    }
}

fn shape(kind: &str) -> Value {
    let mut shape = json!({ "format": format(kind) });
    if let Some(name) = json_type(kind) {
        shape["type"] = json!(name);
    }
    if let Some(element) = kind.strip_suffix("[]") {
        let element = json_type(element);
        shape["items"] = element.map_or(json!({}), |name| json!({ "type": name }));
    }
    shape
}

/// A constant, where the expression is one: PostgREST gives up on whatever does not read as JSON.
fn default(kind: &str, expression: Option<&str>) -> Option<Value> {
    let expression = expression?;
    if json_type(kind) != Some("string") {
        return serde_json::from_str(expression).ok();
    }
    let constant = expression.strip_suffix(kind).and_then(|rest| rest.strip_suffix("::"));
    let text = constant.map_or(expression, |constant| constant.trim_matches('\''));
    serde_json::from_str(&format!("\"{text}\"")).ok()
}

fn calls(function: &Function) -> Value {
    let properties: Map<String, Value> = function
        .parameters
        .iter()
        .map(|parameter| (parameter.name.clone(), shape(&parameter.kind)))
        .collect();
    let mut arguments = json!({ "type": "object" });
    if !properties.is_empty() {
        arguments["properties"] = json!(properties);
    }
    let parameters = function.parameters.iter();
    let required: Vec<_> = parameters.filter(|p| p.required).map(|p| &p.name).collect();
    if !required.is_empty() {
        arguments["required"] = json!(required);
    }
    if let Some(comment) = &function.comment {
        arguments["description"] = json!(comment);
    }
    let operation = |parameters: Vec<Value>| {
        let mut operation = json!({
            "tags": [format!("(rpc) {}", function.name)],
            "produces": JSON,
            "responses": { "200": { "description": "OK" } },
        });
        if !parameters.is_empty() {
            operation["parameters"] = json!(parameters);
        }
        explain(&mut operation, function.comment.as_deref());
        operation
    };
    let body = json!({ "name": "args", "in": "body", "required": true, "schema": arguments });
    let mut calls = json!({ "post": operation(vec![body, refer("preferParams")]) });
    if !function.volatile {
        calls["get"] = operation(function.parameters.iter().map(in_query).collect());
    }
    calls
}

fn in_query(parameter: &Parameter) -> Value {
    let mut described =
        json!({ "name": parameter.name, "in": "query", "required": parameter.required });
    if parameter.variadic {
        let element = parameter.kind.trim_end_matches("[]");
        described["type"] = json!("array");
        described["collectionFormat"] = json!("multi");
        described["items"] = shape(element);
        return described;
    }
    // A URL has no way to write a list or an object, so either is text there.
    let kind = json_type(&parameter.kind).filter(|kind| *kind != "array").unwrap_or("string");
    described["type"] = json!(kind);
    described["format"] = json!(format(&parameter.kind));
    described
}
