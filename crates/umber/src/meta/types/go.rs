//! What `supabase gen types go` writes.

use super::{Catalog, PgType, is_optional, pascal, quote};

/// The name in Go, its type, and the name in the database.
type Field<'a> = (String, String, &'a str);

const ANY: &str = "interface{}";
const OBJECT: &str = "map[string]interface{}";

impl Catalog {
    pub(super) fn go(&self) -> String {
        let structs = |kinds, operations: &[&str]| {
            let mut structs = vec![];
            for relation in self.shown(kinds) {
                for operation in operations {
                    let fields = relation.columns.iter().map(|column| {
                        let nullable = is_optional(column, operation);
                        let type_ = go_type(&self.types, &column.type_, nullable);
                        (pascal(&column.name), type_, &*column.name)
                    });
                    let name = pascal(&relation.schema) + &pascal(&relation.name) + operation;
                    structs.push(structure(&name, &fields.collect::<Vec<_>>()));
                }
            }
            structs.join("\n\n")
        };
        let composites = self.composites().map(|each| {
            let fields = each.attributes.iter().map(|attribute| {
                // Looked up by what SQL calls it, `integer` for `int4`, most types come to anything at all.
                let name = self.type_(attribute.type_).map_or("", |type_| &type_.format);
                (pascal(&attribute.name), go_type(&[], name, false), &*attribute.name)
            });
            let name = pascal(&each.schema) + &pascal(&each.name);
            structure(&name, &fields.collect::<Vec<_>>())
        });
        let all = format!(
            "package database\n\n{}\n\n{}\n\n{}\n\n{}",
            structs(&['r'], &["Select", "Insert", "Update"]),
            structs(&['v'], &["Select"]),
            structs(&['m'], &["Select"]),
            composites.collect::<Vec<_>>().join("\n\n")
        );
        format!("{}\n", all.trim_end())
    }
}

/// Aligned as gofmt has it.
fn structure(name: &str, fields: &[Field]) -> String {
    let names = fields.iter().map(|(name, _, _)| name.len()).max().unwrap_or_default();
    let types = fields.iter().map(|(_, type_, _)| type_.len()).max().unwrap_or_default();
    let fields = fields.iter().map(|(name, type_, column)| {
        let tag = format!("json:{}", quote(column));
        let tag = if tag.contains('`') { quote(&tag) } else { format!("`{tag}`") };
        format!("  {name:names$} {type_:types$} {tag}")
    });
    format!("type {name} struct {{\n{}\n}}", fields.collect::<Vec<_>>().join("\n"))
}

fn go_type(types: &[PgType], name: &str, nullable: bool) -> String {
    let named = |is: fn(&PgType) -> bool| types.iter().any(|each| each.name == name && is(each));
    let known = match name {
        _ if named(|each| !each.labels.is_empty()) => "string",
        "bool" => "bool",
        "int2" => "int16",
        "int4" => "int32",
        "int8" => "int64",
        "float4" => "float32",
        "float8" | "numeric" => "float64",
        "bytea" => return "[]byte".into(),
        "bpchar" | "varchar" | "date" | "text" | "citext" | "time" | "timetz" | "timestamp"
        | "timestamptz" | "interval" | "uuid" | "vector" | "int4range" | "int4multirange"
        | "int8range" | "int8multirange" | "numrange" | "nummultirange" | "tsrange"
        | "tsmultirange" | "tstzrange" | "tstzmultirange" | "daterange" | "datemultirange" => {
            "string"
        }
        "json" | "jsonb" => return ANY.into(),
        _ if named(|each| !each.attributes.is_empty()) => return OBJECT.into(),
        _ => {
            return match name.strip_prefix('_') {
                Some(item) => format!("[]{} ", go_type(types, item, nullable)),
                None => ANY.into(),
            };
        }
    };
    if nullable { format!("*{known}") } else { known.into() }
}
