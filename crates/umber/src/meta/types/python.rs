//! What `supabase gen types python` writes.

use super::{Catalog, Column, PgType, is_optional, pascal, quote};

const HEAD: &str = "from __future__ import annotations

import datetime
import uuid
from typing import (
    Annotated,
    Any,
    List,
    Literal,
    Optional,
    TypedDict,
)
from typing_extensions import NotRequired, TypeAlias

from pydantic import BaseModel, Field, JsonValue";

impl Catalog {
    pub(super) fn python(&self) -> String {
        // Of every schema, since columns can be of any.
        let enums = self.types.iter().filter(|each| !each.labels.is_empty()).map(|each| {
            let labels: Vec<_> = each.labels.iter().map(|label| quote(label)).collect();
            format!("{}: TypeAlias = Literal[{}]", class_of(each), labels.join(", "))
        });
        let tables = self.shown(&['r']).flat_map(|table| {
            let name = pascal(&table.schema) + &pascal(&table.name);
            let written = |operation: &str| {
                let fields = table.columns.iter().map(|each| {
                    let type_ = format!("Annotated[{}, {}]", self.python_type(each), alias(each));
                    let type_ = match is_optional(each, operation) {
                        true => format!("NotRequired[{type_}]"),
                        false => type_,
                    };
                    format!("    {}: {type_}", snake(&each.name))
                });
                class(&format!("{name}{operation}(TypedDict)"), fields)
            };
            [self.model(&name, &table.columns), written("Insert"), written("Update")]
        });
        let views = |kinds| {
            self.shown(kinds).map(|view| {
                self.model(&(pascal(&view.schema) + &pascal(&view.name)), &view.columns)
            })
        };
        let composites = self.composites().map(|each| {
            let fields = each.attributes.iter().filter_map(|attribute| {
                let type_ = self.type_(attribute.type_)?;
                let type_ = self.python_name(&type_.name, &type_.schema);
                let (name, alias) = (snake(&attribute.name), quote(&attribute.name));
                Some(format!("    {name}: Optional[{type_}] = Field(alias={alias})"))
            });
            class(&format!("{}(BaseModel)", class_of(each)), fields)
        });
        let parts = [
            HEAD.to_owned(),
            joined(enums),
            joined(tables),
            joined(views(&['v'])),
            joined(views(&['m'])),
            joined(composites),
        ];
        format!("{}\n", parts.join("\n\n").trim_end())
    }

    fn model(&self, name: &str, columns: &[Column]) -> String {
        let fields = columns.iter().map(|each| {
            format!("    {}: {} = {}", snake(&each.name), self.python_type(each), alias(each))
        });
        class(&format!("{name}(BaseModel)"), fields)
    }

    fn python_type(&self, column: &Column) -> String {
        let type_ = self.python_name(&column.type_, &column.type_schema);
        if column.nullable { format!("Optional[{type_}]") } else { type_ }
    }

    fn python_name(&self, name: &str, schema: &str) -> String {
        if let Some(item) = name.strip_prefix('_') {
            return format!("List[{}]", self.python_name(item, schema));
        }
        let type_ = self.types.iter().find(|each| each.name == name && each.schema == schema);
        let known = match name {
            _ if type_.is_some_and(|each| !each.labels.is_empty()) => "",
            "bool" => "bool",
            "int2" | "int4" | "int8" => "int",
            "float4" | "float8" | "numeric" => "float",
            "bytea" => "bytes",
            "date" => "datetime.date",
            "time" | "timetz" => "datetime.time",
            "timestamp" | "timestamptz" => "datetime.datetime",
            "uuid" => "uuid.UUID",
            "vector" => "list[Any]",
            "json" | "jsonb" => "JsonValue",
            "bpchar" | "varchar" | "string" | "text" | "citext" | "interval" | "int4range"
            | "int4multirange" | "int8range" | "int8multirange" | "numrange" | "nummultirange"
            | "tsrange" | "tsmultirange" | "tstzrange" | "tstzmultirange" | "daterange"
            | "datemultirange" => "str",
            _ => "",
        };
        match type_ {
            Some(type_) if known.is_empty() => class_of(type_),
            None if known.is_empty() => "Any".into(),
            _ => known.into(),
        }
    }
}

fn class_of(type_: &PgType) -> String {
    pascal(&type_.schema) + &pascal(&type_.name)
}

fn class(head: &str, fields: impl Iterator<Item = String>) -> String {
    let fields: Vec<_> = fields.collect();
    let fields = if fields.is_empty() { "    pass".into() } else { fields.join("\n") };
    format!("class {head}:\n{fields}")
}

fn alias(column: &Column) -> String {
    format!("Field(alias={})", quote(&column.name))
}

fn joined(parts: impl Iterator<Item = String>) -> String {
    parts.collect::<Vec<_>>().join("\n\n")
}

/// `Pokemon-Center` as `pokemon_center`.
fn snake(name: &str) -> String {
    let mut snake = String::new();
    for c in name.chars() {
        match c {
            c if c.is_ascii_alphanumeric() => snake.push(c.to_ascii_lowercase()),
            _ if snake.ends_with('_') => {}
            _ => snake.push('_'),
        }
    }
    snake
}
