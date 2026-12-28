//! What a client asks to be told of: `{"event", "schema", "table", "filter", "select"}`.

use serde_json::{Value, json};

use super::pattern::{Token, Work, is_like};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    Insert,
    Update,
    Delete,
}

impl Event {
    pub fn name(self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Filter {
    pub column: String,
    /// One of [`OPERATORS`].
    pub operator: &'static str,
    /// As PostgreSQL reads it; for `in`, an array.
    pub value: String,
    pub negated: bool,
}

const OPERATORS: [&str; 13] = [
    "eq",
    "neq",
    "lt",
    "lte",
    "gt",
    "gte",
    "in",
    "like",
    "ilike",
    "is",
    "match",
    "imatch",
    "isdistinct",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Watch {
    /// None is any.
    pub event: Option<Event>,
    /// Patterns, as `like` has them; `*` is any.
    pub schema: String,
    pub table: String,
    pub filters: Vec<Filter>,
    /// None is every column.
    pub select: Option<Vec<String>>,
}

/// Whether a name is like `pattern`, in which nothing is escaped.
fn is_named_like(pattern: &str, name: &str) -> bool {
    let tokens = pattern.chars().map(|one| match one {
        '%' => Token::Anything,
        '_' => Token::One,
        one => Token::Is(one),
    });
    let (tokens, name): (Vec<_>, Vec<_>) = (tokens.collect(), name.chars().collect());
    is_like(&tokens, &name, &mut Work::of(u64::MAX)).unwrap_or_default()
}

impl Filter {
    /// Whether its value is a pattern, which PostgreSQL is not asked about.
    pub fn is_pattern(&self) -> bool {
        self.operator.ends_with("like") || self.operator.ends_with("match")
    }
}

impl Watch {
    /// In the reference's words when it cannot be made out.
    pub fn read(wanted: &Value) -> Result<Self, String> {
        let select = match &wanted["select"] {
            Value::Array(columns) => {
                Some(columns.iter().filter_map(|one| one.as_str().map(str::to_owned)).collect())
            }
            Value::String(_) => {
                let example = r#"e.g. select: ["col1", "col2"]"#;
                let message =
                    "Error parsing `select` params: expected a list of column name strings";
                return Err(format!("{message}, {example}"));
            }
            _ => None,
        };
        let text = |field: &str| match &wanted[field] {
            Value::Null => Ok(None),
            Value::String(text) => Ok(Some(text.as_str())),
            _ => Err(()),
        };
        let nothing = || {
            format!(
                "No subscription params provided. Please provide at least a `schema` or `table` to subscribe to: {wanted}"
            )
        };
        let given = (text("schema"), text("table"), text("filter"));
        let (Ok(schema), Ok(table), Ok(filter)) = given else { return Err(nothing()) };
        if (schema.is_none() && table.is_none())
            || (filter.is_some() && (schema.is_none() || table.is_none()))
        {
            return Err(nothing());
        }
        let watch = Self {
            event: match wanted["event"].as_str().unwrap_or_default().to_uppercase().as_str() {
                "INSERT" => Some(Event::Insert),
                "UPDATE" => Some(Event::Update),
                "DELETE" => Some(Event::Delete),
                _ => None,
            },
            schema: schema.unwrap_or("public").into(),
            table: table.unwrap_or("*").into(),
            filters: filters(filter.unwrap_or_default())
                .map_err(|reason| format!("Error parsing `filter` params: {reason}"))?,
            select,
        };
        if watch.select.is_some() && [&watch.schema, &watch.table].contains(&&"*".to_owned()) {
            let message = "Column selection is not supported for wildcard subscriptions. \
                           Provide an explicit schema and table name.";
            return Err(message.into());
        }
        Ok(watch)
    }

    pub fn covers(&self, event: Event, schema: &str, table: &str) -> bool {
        let is = |pattern: &str, name| pattern == "*" || is_named_like(pattern, name);
        self.event.is_none_or(|one| one == event)
            && is(&self.schema, schema)
            && is(&self.table, table)
    }

    /// For a message, as the reference writes it.
    pub fn describe(&self) -> String {
        let filters = self.filters.iter().map(|filter| {
            let Filter { column, operator, value, negated } = filter;
            format!("{{{column:?}, {operator:?}, {value:?}, {negated}}}")
        });
        let filters = filters.collect::<Vec<_>>().join(", ");
        let select = self.select.as_ref().map_or("nil".into(), |columns| format!("{columns:?}"));
        let event = self.event.map_or("*", Event::name);
        let Self { schema, table, .. } = self;
        format!(
            "[event: {event}, schema: {schema}, table: {table}, filters: [{filters}], select: {select}]"
        )
    }
}

/// `column=operator.value`, several divided by commas, of which all have to hold.
fn filters(text: &str) -> Result<Vec<Filter>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(vec![]);
    }
    parts(text).into_iter().map(filter).collect()
}

/// Divides at commas that are in neither parentheses nor quotes.
fn parts(text: &str) -> Vec<&str> {
    let (mut parts, mut start, mut depth, mut quoted) = (vec![], 0, 0_usize, false);
    let mut before = '\0';
    let mut characters = text.char_indices();
    while let Some((at, one)) = characters.next() {
        match one {
            '\\' if quoted => drop(characters.next()),
            '"' if quoted => quoted = false,
            // Elsewhere it is a character like any other.
            '"' if ['.', '(', ','].contains(&before) => quoted = true,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.saturating_sub(1),
            ',' if !quoted && depth == 0 => {
                parts.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
        before = one;
    }
    parts.push(&text[start..]);
    parts
}

fn filter(text: &str) -> Result<Filter, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("filter must not contain empty segments (check for extra commas)".into());
    }
    let unknown = |parts: &[&str]| Err(json!(parts).to_string().replace("\",\"", "\", \""));
    let Some((column, condition)) = text.split_once('=') else { return unknown(&[text]) };
    let (negated, condition) =
        condition.strip_prefix("not.").map_or((false, condition), |rest| (true, rest));
    let Some((operator, value)) = condition.split_once('.') else { return unknown(&[condition]) };
    let Some(operator) = OPERATORS.into_iter().find(|one| *one == operator) else {
        return unknown(&[operator, value]);
    };
    let value = if operator == "in" {
        let list = value.strip_prefix('(').and_then(|value| value.strip_suffix(')'));
        let list = list.ok_or("`in` filter value must be wrapped by parentheses")?;
        format!("{{{list}}}")
    } else {
        unquoted(value).unwrap_or_else(|| value.to_owned())
    };
    Ok(Filter { column: column.into(), operator, value, negated })
}

/// What is between quotes, if the whole is.
fn unquoted(value: &str) -> Option<String> {
    let mut characters = value.strip_prefix('"')?.chars();
    let mut text = String::new();
    loop {
        match characters.next()? {
            '"' => return characters.next().is_none().then_some(text),
            '\\' => text.push(characters.next()?),
            one => text.push(one),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(column: &str, operator: &'static str, value: &str, negated: bool) -> Filter {
        Filter { column: column.into(), operator, value: value.into(), negated }
    }

    #[test]
    fn reads_filters_as_the_reference_does() {
        for (text, expected) in [
            ("  ", vec![]),
            ("a=eq.1", vec![filter("a", "eq", "1", false)]),
            ("a=eq.x=y.z", vec![filter("a", "eq", "x=y.z", false)]),
            ("a=not.like.b%", vec![filter("a", "like", "b%", true)]),
            ("a=in.(1,\"b,)\",c)", vec![filter("a", "in", "{1,\"b,)\",c}", false)]),
            ("a=gt.0, b=lt.9", vec![filter("a", "gt", "0", false), filter("b", "lt", "9", false)]),
            (
                r#"a=eq."b,\"c\"",d=is.null"#,
                vec![filter("a", "eq", "b,\"c\"", false), filter("d", "is", "null", false)],
            ),
            ("a=eq.5\"x", vec![filter("a", "eq", "5\"x", false)]),
            ("a=eq.\"b\"c", vec![filter("a", "eq", "\"b\"c", false)]),
            ("a=eq.(b,c", vec![filter("a", "eq", "(b,c", false)]),
        ] {
            assert_eq!(filters(text), Ok(expected), "{text}");
        }
        for (text, reason) in [
            ("undefined", r#"["undefined"]"#),
            ("a=1", r#"["1"]"#),
            ("a=foo.hey", r#"["foo", "hey"]"#),
            ("a=eq.1,", "filter must not contain empty segments (check for extra commas)"),
            ("a=in.1", "`in` filter value must be wrapped by parentheses"),
        ] {
            assert_eq!(filters(text), Err(reason.into()), "{text}");
        }
    }

    #[test]
    fn says_what_is_wrong_with_the_rest() {
        let refused = |wanted: Value| Watch::read(&wanted).unwrap_err();
        for wanted in [
            json!({}),
            json!({ "event": "*" }),
            json!({ "schema": 1 }),
            json!({ "table": "t", "filter": "a=eq.1" }),
            json!({ "schema": "s", "table": "t", "filter": 3 }),
        ] {
            assert!(refused(wanted).starts_with("No subscription params provided."));
        }
        assert!(refused(json!({ "schema": "s", "select": "a" })).contains("`select`"));
        assert!(refused(json!({ "schema": "s", "select": [] })).contains("wildcard"));
        let wrong = json!({ "schema": "s", "table": "t", "filter": "x" });
        assert_eq!(refused(wrong), r#"Error parsing `filter` params: ["x"]"#);
    }

    #[test]
    fn covers_what_its_patterns_and_event_do() {
        let watch = |wanted| Watch::read(&wanted).unwrap();
        let all = watch(json!({ "schema": "public", "event": "odd" }));
        assert!(all.covers(Event::Delete, "public", "anything"));
        assert!(!all.covers(Event::Delete, "publics", "anything"));
        let some = watch(json!({ "table": "a_%c", "event": "insert", "select": ["x", 1] }));
        assert!(some.covers(Event::Insert, "public", "abbbc"));
        assert!(!some.covers(Event::Insert, "public", "ac"));
        for (pattern, text, expected) in [
            ("", "", true),
            ("%", "", true),
            ("%a%b%", "xaxxbx", true),
            ("%ab", "aab", true),
            ("a%b", "abc", false),
        ] {
            assert_eq!(is_named_like(pattern, text), expected, "{pattern} {text}");
        }
        assert!(!is_named_like(&"%a".repeat(1000), &"a".repeat(999)));
        assert!(!some.covers(Event::Update, "public", "abbbc"));
        assert!(watch(json!({ "table": "t", "event": "DELETE" })).covers(
            Event::Delete,
            "public",
            "t"
        ));
        assert_eq!(
            some.describe(),
            r#"[event: INSERT, schema: public, table: a_%c, filters: [], select: ["x"]]"#
        );
        let one = watch(json!({ "schema": "s", "table": "t", "filter": "a=eq.1" }));
        let described =
            r#"[event: *, schema: s, table: t, filters: [{"a", "eq", "1", false}], select: nil]"#;
        assert_eq!(one.describe(), described);
        assert_eq!([Event::Update.name(), Event::Delete.name()], ["UPDATE", "DELETE"]);
    }
}
