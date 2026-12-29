//! What postgres-meta writes for Swift, which goes with supabase-swift 2. The CLI leaves it to a tool of the third.

use super::{Catalog, Column, PgType, is_optional, pascal};

struct Property<'a> {
    name: String,
    type_: String,
    column: &'a str,
    identity: bool,
}

/// How lines are written: each one deeper than its schema by a level or two.
struct Writer {
    access: &'static str,
    lines: Vec<String>,
}

impl Catalog {
    pub(super) fn swift(&self, access: &'static str) -> String {
        let head = ["import Foundation", "import Supabase", ""].map(Into::into);
        let mut writer = Writer { access, lines: head.into() };
        for schema in &self.schemas {
            writer.lines.push(format!("{access} enum {}Schema {{", type_name(schema)));
            self.swift_schema(schema, &mut writer);
            writer.lines.push("}".into());
        }
        format!("{}\n", writer.lines.join("\n"))
    }

    fn swift_schema(&self, schema: &str, writer: &mut Writer) {
        for each in self.types.iter().filter(|each| each.schema == schema) {
            if !each.labels.is_empty() {
                let cases = each.labels.iter().map(|label| (property_name(label), &**label));
                let head =
                    format!("{}: String, Codable, Hashable, Sendable", type_name(&each.name));
                writer.enumeration("  ", &head, cases);
            }
        }
        let relations =
            |kinds: &'static [char]| self.shown(kinds).filter(move |each| each.schema == schema);
        for (kinds, operations) in
            [(&['r', 'f'], &["Select", "Insert", "Update"][..]), (&['v', 'm'], &["Select"])]
        {
            for relation in relations(kinds) {
                for operation in operations {
                    let name = type_name(&relation.name) + operation;
                    let properties = relation.columns.iter();
                    let properties = properties.map(|each| self.property(each, operation));
                    writer.structure(&name, &properties.collect::<Vec<_>>());
                }
            }
        }
        for each in self.composites().filter(|each| each.schema == schema) {
            let properties = each.attributes.iter().map(|attribute| {
                // Looked up by what SQL calls it, `integer` for `int4`, most types come to anything at all.
                let name = self.type_(attribute.type_).map_or("", |type_| &type_.format);
                Property {
                    name: type_name(&attribute.name),
                    type_: self.swift_type(name),
                    column: &attribute.name,
                    identity: false,
                }
            });
            writer.structure(&type_name(&each.name), &properties.collect::<Vec<_>>());
        }
    }

    fn property<'a>(&self, column: &'a Column, operation: &str) -> Property<'a> {
        let type_ = self.swift_type(&column.type_);
        Property {
            name: property_name(&column.name),
            type_: if is_optional(column, operation) { type_ + "?" } else { type_ },
            column: &column.name,
            identity: column.identity,
        }
    }

    fn swift_type(&self, name: &str) -> String {
        let known = match name {
            "bool" => "Bool",
            "int2" => "Int16",
            "int4" => "Int32",
            "int8" => "Int64",
            "float4" => "Float",
            "float8" => "Double",
            "numeric" => "Decimal",
            "uuid" => "UUID",
            "bytea" | "bpchar" | "varchar" | "date" | "text" | "citext" | "time" | "timetz"
            | "timestamp" | "timestamptz" | "interval" | "vector" => "String",
            "json" | "jsonb" => "AnyJSON",
            _ => match name.strip_prefix('_') {
                Some(item) => return format!("[{}]", self.swift_type(item)),
                None => "",
            },
        };
        let named =
            |is: fn(&PgType) -> bool| self.types.iter().any(|each| each.name == name && is(each));
        match known {
            "" if named(|each| !each.labels.is_empty()) => type_name(name),
            "" if named(|_| true) => type_name(name) + "Select",
            "" => "AnyJSON".into(),
            known => known.into(),
        }
    }
}

impl Writer {
    fn enumeration<'a>(
        &mut self,
        indent: &str,
        head: &str,
        cases: impl Iterator<Item = (String, &'a str)>,
    ) {
        self.lines.push(format!("{indent}{} enum {head} {{", self.access));
        let cases =
            cases.map(|(name, value)| format!("{indent}  case {name} = {}", literal(value)));
        self.lines.extend(cases);
        self.lines.push(format!("{indent}}}"));
    }

    fn structure(&mut self, name: &str, properties: &[Property]) {
        let access = self.access;
        let identity = properties.iter().find(|each| each.identity);
        let identifiable = if identity.is_some() { ", Identifiable" } else { "" };
        self.lines.push(format!(
            "  {access} struct {name}: Codable, Hashable, Sendable{identifiable} {{"
        ));
        if let Some(Property { name, type_, .. }) = identity.filter(|each| each.name != "id") {
            self.lines.push(format!("    {access} var id: {type_} {{ {name} }}"));
        }
        let all = properties.iter();
        self.lines
            .extend(all.map(|each| format!("    {access} let {}: {}", each.name, each.type_)));
        if !properties.is_empty() {
            let cases = properties.iter().map(|each| (each.name.clone(), each.column));
            self.enumeration("    ", "CodingKeys: String, CodingKey", cases);
        }
        self.lines.push("  }".into());
    }
}

fn literal(value: &str) -> String {
    let mut literal = String::from('"');
    for c in value.chars() {
        match c {
            '\\' | '"' => literal.extend(['\\', c]),
            '\t' => literal.push_str("\\t"),
            '\n' => literal.push_str("\\n"),
            '\r' => literal.push_str("\\r"),
            '\0'..' ' | '\x7f' | '\u{2028}' | '\u{2029}' => literal.extend(c.escape_unicode()),
            c => literal.push(c),
        }
    }
    literal + "\""
}

/// `_key_id` as `_KeyId`.
fn type_name(name: &str) -> String {
    if name.starts_with('_') { format!("_{}", pascal(name)) } else { pascal(name) }
}

/// `pokemon_center` as `pokemonCenter`.
fn property_name(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    let (first, others) = match name.find(|c: char| !c.is_ascii_alphanumeric()) {
        Some(end) => name.split_at(end),
        None => (&*name, ""),
    };
    let name = first.to_owned() + &pascal(others);
    if ["in", "default", "case"].contains(&&*name) { format!("`{name}`") } else { name }
}
