//! What a search is narrowed to by metadata: `{"genre": "jazz", "year": {"$gte": 1960}}`, `{"$or": [ … ]}`.

use serde_json::Value;
use sqlx::types::Json;
use sqlx::{Postgres, QueryBuilder};

use super::{is_plain, must, parameter};
use crate::storage::error::StorageError;

type Query = QueryBuilder<Postgres>;

/// Adds a condition on a column `metadata`.
pub fn push(query: &mut Query, filter: &Value, hidden: &[String]) -> Result<(), StorageError> {
    let fields = filter.as_object().ok_or_else(|| must("/filter", "be object"))?;
    if fields.is_empty() {
        return Err(parameter("Filter must contain at least one clause"));
    }
    let mut before = "(";
    for (name, value) in fields {
        query.push(before);
        before = " and ";
        match (name.as_str(), value) {
            ("$and" | "$or", Value::Array(all)) if fields.len() == 1 && !all.is_empty() => {
                let with = if name == "$and" { " and " } else { " or " };
                for (at, one) in all.iter().enumerate() {
                    query.push(if at > 0 { with } else { "" });
                    push(query, one, hidden)?;
                }
            }
            (name, _) if name.starts_with('$') => {
                let what = "have $and or $or by itself, with a list of filters";
                return Err(must("/filter", what));
            }
            (name, _) if hidden.iter().any(|one| one == name) => {
                let message = format!("Metadata key \"{name}\" is configured as non-filterable");
                return Err(parameter(message));
            }
            (name, Value::Object(operators)) if !operators.is_empty() => {
                for (at, (operator, value)) in operators.iter().enumerate() {
                    query.push(if at > 0 { " and " } else { "" });
                    push_one(query, name, operator, value)?;
                }
            }
            (name, value) => push_one(query, name, "$eq", value)?,
        }
    }
    query.push(")");
    Ok(())
}

/// A field that is not there meets none of these but `{"$exists": false}`; one that is a list, whichever any of its
/// items does, and `$ne` and `$nin` when none does.
fn push_one(
    query: &mut Query,
    name: &str,
    operator: &str,
    value: &Value,
) -> Result<(), StorageError> {
    let field = |query: &mut Query, before: &str| {
        query.push(before).push("(metadata -> ").push_bind(name.to_owned()).push(")");
    };
    match (operator, value) {
        // A list contains its items, and any other value itself.
        ("$eq", value) if is_plain(value) => field(query, ""),
        ("$ne", value) if is_plain(value) => field(query, "not "),
        ("$in" | "$nin", Value::Array(all)) if !all.is_empty() && all.iter().all(is_plain) => {
            field(query, if operator == "$in" { "" } else { "not " });
            let all: Vec<_> = all.iter().map(Json).collect();
            query.push(" @> any(").push_bind(all).push(")");
            return Ok(());
        }
        ("$gt" | "$gte" | "$lt" | "$lte", Value::Number(_)) => {
            field(query, "(jsonb_typeof(");
            query.push(") = 'number' and ");
            field(query, "");
            let sign = match operator {
                "$gt" => " > ",
                "$gte" => " >= ",
                "$lt" => " < ",
                _ => " <= ",
            };
            query.push(sign).push_bind(Json(value.clone())).push(")");
            return Ok(());
        }
        ("$exists", Value::Bool(there)) => {
            field(query, "");
            query.push(if *there { " is not null" } else { " is null" });
            return Ok(());
        }
        _ => {
            let what = "be text, a number, true or false, or an object of $eq, $ne, $gt, $gte, $lt, $lte, $in, $nin \
                        and $exists, each with what it takes";
            return Err(must(&format!("/filter/{name}"), what));
        }
    }
    query.push(" @> ").push_bind(Json(value.clone()));
    Ok(())
}
