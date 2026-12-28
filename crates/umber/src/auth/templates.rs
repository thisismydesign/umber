//! Mail templates in the part of Go's language that people write for Supabase: values, `if`, `eq`, `ne`, `and`, `or`,
//! `not`. As in Go, where a value stands decides how it is escaped.

use percent_encoding::{AsciiSet, CONTROLS, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;

/// What a template may name; `Data` is the user's own metadata, and goes deeper.
const NAMES: [&str; 14] = [
    "ConfirmationURL",
    "Data",
    "Email",
    "FactorType",
    "NewEmail",
    "OldEmail",
    "OldPhone",
    "Phone",
    "Provider",
    "RedirectTo",
    "SendingTo",
    "SiteURL",
    "Token",
    "TokenHash",
];
/// What Go writes for a value that has no safe form where it stands.
const UNSAFE: &str = "ZgotmplZ";

#[derive(Clone, Debug)]
pub struct Template {
    nodes: Vec<Node>,
    html: bool,
}

#[derive(Clone, Debug)]
enum Node {
    Text(String),
    Value(Expression),
    /// Conditions with what they show, tried in order; the last may be `else`.
    If(Vec<(Expression, Vec<Node>)>),
}

#[derive(Clone, Debug)]
enum Expression {
    Literal(Value),
    Path(Vec<String>),
    Call(Function, Vec<Expression>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Function {
    And,
    Or,
    Not,
    Eq,
    Ne,
}

impl Template {
    pub fn html(source: &str) -> Result<Self, String> {
        let template = Self::parse(&without_comments(source)?, true)?;
        check(&template.nodes, &mut String::new())?;
        Ok(template)
    }

    pub fn plain(source: &str) -> Result<Self, String> {
        Self::parse(source, false)
    }

    fn parse(source: &str, html: bool) -> Result<Self, String> {
        let mut parts = split(source)?.into_iter();
        let (nodes, end) = block(&mut parts)?;
        match end {
            None => Ok(Self { nodes, html }),
            Some(end) => Err(format!("{{{{ {end} }}}} without an if")),
        }
    }

    pub fn render(&self, values: &Value) -> String {
        let mut written = String::new();
        self.write(&self.nodes, values, &mut written);
        written
    }

    fn write(&self, nodes: &[Node], values: &Value, written: &mut String) {
        for node in nodes {
            match node {
                Node::Text(text) => written.push_str(text),
                Node::Value(expression) => {
                    let text = shown(&expression.value(values));
                    let text = if self.html { place(written).escape(&text) } else { text };
                    written.push_str(&text);
                }
                Node::If(branches) => {
                    let mut branches = branches.iter();
                    if let Some((_, nodes)) = branches.find(|(when, _)| holds(&when.value(values)))
                    {
                        self.write(nodes, values, written);
                    }
                }
            }
        }
    }
}

impl Expression {
    fn value(&self, values: &Value) -> Value {
        match self {
            Self::Literal(value) => value.clone(),
            Self::Path(path) => {
                path.iter().fold(values, |value, name| &value[name.as_str()]).clone()
            }
            Self::Call(function, arguments) => {
                let given: Vec<Value> = arguments.iter().map(|given| given.value(values)).collect();
                let last = given.len() - 1;
                match function {
                    Function::Not => (!holds(&given[0])).into(),
                    Function::Eq => given[1..].contains(&given[0]).into(),
                    Function::Ne => (given[0] != given[1]).into(),
                    // The value that settles it, not whether it holds.
                    Function::And => {
                        given[given.iter().position(|v| !holds(v)).unwrap_or(last)].clone()
                    }
                    Function::Or => given[given.iter().position(holds).unwrap_or(last)].clone(),
                }
            }
        }
    }
}

fn holds(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
    }
}

fn shown(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

// Reading

enum Part {
    Text(String),
    Action(String),
}

fn split(source: &str) -> Result<Vec<Part>, String> {
    let mut parts = vec![];
    let mut rest = source;
    let mut trimming = false;
    while let Some((text, after)) = rest.split_once("{{") {
        let (action, after) = after.split_once("}}").ok_or("{{ without }}")?;
        let text = if trimming { text.trim_start() } else { text };
        let trims = action.starts_with("- ");
        parts.push(Part::Text(if trims { text.trim_end() } else { text }.into()));
        trimming = action.ends_with(" -");
        let action = if trims { &action[1..] } else { action };
        let action = if trimming { &action[..action.len() - 1] } else { action }.trim();
        if !(action.starts_with("/*") && action.ends_with("*/")) {
            parts.push(Part::Action(action.into()));
        }
        rest = after;
    }
    parts.push(Part::Text(if trimming { rest.trim_start() } else { rest }.into()));
    Ok(parts)
}

/// The nodes up to an action that ends them, and that action.
fn block(parts: &mut impl Iterator<Item = Part>) -> Result<(Vec<Node>, Option<String>), String> {
    let mut nodes = vec![];
    while let Some(part) = parts.next() {
        match part {
            Part::Text(text) => nodes.push(Node::Text(text)),
            Part::Action(action) => {
                if let Some(condition) = action.strip_prefix("if ") {
                    nodes.push(Node::If(branches(condition, parts)?));
                } else if action == "end" || action == "else" || action.starts_with("else ") {
                    return Ok((nodes, Some(action)));
                } else {
                    nodes.push(Node::Value(expression(&action)?));
                }
            }
        }
    }
    Ok((nodes, None))
}

fn branches(
    condition: &str,
    parts: &mut impl Iterator<Item = Part>,
) -> Result<Vec<(Expression, Vec<Node>)>, String> {
    let mut branches = vec![];
    let mut condition = expression(condition)?;
    let mut last = false;
    loop {
        let (nodes, end) = block(parts)?;
        branches.push((condition, nodes));
        condition = match end.as_deref() {
            None => return Err("{{ if }} without {{ end }}".into()),
            Some("end") => return Ok(branches),
            Some(end) if last => return Err(format!("{{{{ {end} }}}} after {{{{ else }}}}")),
            Some("else") => {
                last = true;
                Expression::Literal(true.into())
            }
            Some(end) => {
                let condition = end.strip_prefix("else if ");
                expression(condition.ok_or_else(|| format!("cannot read {{{{ {end} }}}}"))?)?
            }
        };
    }
}

fn expression(source: &str) -> Result<Expression, String> {
    let unreadable = || format!("cannot read {{{{ {source} }}}}");
    let words = words(source).ok_or_else(unreadable)?;
    let mut words = words.iter().map(String::as_str).peekable();
    let read = call(&mut words).ok_or_else(unreadable)?;
    if words.next().is_some() { Err(unreadable()) } else { Ok(read) }
}

/// Paths, names, literals and brackets, each by itself.
fn words(source: &str) -> Option<Vec<String>> {
    let mut words = vec![];
    let mut rest = source.trim_start();
    while let Some(first) = rest.chars().next() {
        let length = match first {
            '(' | ')' => 1,
            // A string is JSON's, escapes and all.
            '"' => {
                let mut escaped = false;
                let end = rest[1..].find(|c| {
                    let ends = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    ends
                });
                end? + 2
            }
            _ => rest.find(|c: char| c.is_whitespace() || "()\"".contains(c)).unwrap_or(rest.len()),
        };
        words.push(rest[..length].to_owned());
        rest = rest[length..].trim_start();
    }
    Some(words)
}

fn call<'b>(words: &mut std::iter::Peekable<impl Iterator<Item = &'b str>>) -> Option<Expression> {
    let (function, takes) = match *words.peek()? {
        "and" => (Function::And, 1..=usize::MAX),
        "or" => (Function::Or, 1..=usize::MAX),
        "not" => (Function::Not, 1..=1),
        "eq" => (Function::Eq, 2..=usize::MAX),
        "ne" => (Function::Ne, 2..=2),
        _ => return operand(words),
    };
    words.next();
    let mut arguments = vec![];
    while words.peek().is_some_and(|word| *word != ")") {
        arguments.push(operand(words)?);
    }
    takes.contains(&arguments.len()).then_some(Expression::Call(function, arguments))
}

fn operand<'b>(
    words: &mut std::iter::Peekable<impl Iterator<Item = &'b str>>,
) -> Option<Expression> {
    let word = words.next()?;
    if word == "(" {
        let inner = call(words)?;
        return (words.next() == Some(")")).then_some(inner);
    }
    if let Some(path) = word.strip_prefix('.') {
        let path: Vec<String> = path.split('.').map(str::to_owned).collect();
        let known = NAMES.contains(&path[0].as_str()) && (path[0] == "Data" || path.len() == 1);
        return known.then_some(Expression::Path(path));
    }
    serde_json::from_str(word).ok().map(Expression::Literal)
}

/// Go leaves them out of what it renders; a value in one would have no safe form.
fn without_comments(source: &str) -> Result<String, String> {
    let mut kept = String::new();
    let mut rest = source;
    while let Some((before, after)) = rest.split_once("<!--") {
        kept.push_str(before);
        // The rules of a style may stand in one.
        if place(&kept) == Place::Nowhere {
            kept.push_str("<!--");
            rest = after;
            continue;
        }
        let (comment, after) = after.split_once("-->").unwrap_or((after, ""));
        let mut actions =
            comment.split("{{").skip(1).map(|action| action.trim_start_matches(['-', ' ']));
        if actions.any(|action| ["if", "else", "end"].iter().any(|word| action.starts_with(word))) {
            return Err(format!("a condition in a comment: <!--{comment}-->"));
        }
        rest = after;
    }
    Ok(kept + rest)
}

/// Refuses a value where there is no safe form for it, whichever way the conditions go.
fn check(nodes: &[Node], written: &mut String) -> Result<(), String> {
    for node in nodes {
        match node {
            Node::Text(text) => written.push_str(text),
            Node::Value(_) if matches!(place(written), Place::Nowhere) => {
                let start = written.rfind('<').unwrap_or_default();
                let near = &written[start..];
                return Err(format!(
                    "a value after `{near}`: it can stand in text and in quoted attributes only, not in scripts or styles"
                ));
            }
            Node::Value(_) => written.push('x'),
            Node::If(branches) => {
                let before = written.clone();
                for (_, nodes) in branches.iter().rev() {
                    written.clone_from(&before);
                    check(nodes, written)?;
                }
            }
        }
    }
    Ok(())
}

// Escaping

/// Where in a page the next value stands.
#[derive(Debug, PartialEq)]
enum Place<'a> {
    Text,
    /// In an address, after this much of it.
    Address(&'a str),
    Nowhere,
}

/// Holds for what a template has written so far, since no value leaves the place it was escaped for.
fn place(written: &str) -> Place<'_> {
    enum At {
        Text,
        Tag,
        /// By which mark, and from where.
        Quoted(char, usize),
        Raw(&'static str),
    }
    let mut at = At::Text;
    // Where the tag starts, and what is left of it to read a name from.
    let (mut tag, mut names) = (0, 0);
    for (index, c) in written.char_indices() {
        let next = index + c.len_utf8();
        match at {
            At::Text if c == '<' => {
                let after = written[next..].chars().next();
                if after.is_none_or(|c| c.is_ascii_alphabetic() || c == '/') {
                    (at, tag, names) = (At::Tag, next, next);
                }
            }
            At::Tag if c == '>' => {
                let name = written[tag..].to_ascii_lowercase();
                let raw = [("script", "</script"), ("style", "</style")];
                let raw = raw.into_iter().find(|(raw, _)| name.starts_with(raw));
                at = raw.map_or(At::Text, |(_, end)| At::Raw(end));
            }
            At::Tag if c == '"' || c == '\'' => at = At::Quoted(c, index),
            At::Quoted(quote, _) if c == quote => (at, names) = (At::Tag, next),
            At::Raw(end) if c == '>' && written[..index].to_ascii_lowercase().ends_with(end) => {
                at = At::Text;
            }
            _ => {}
        }
    }
    let start = match at {
        At::Text => return Place::Text,
        At::Tag | At::Raw(_) => return Place::Nowhere,
        At::Quoted(_, start) => start,
    };
    let names = written[names..start].trim_end().trim_end_matches('=').trim_end();
    let name = names.rsplit(char::is_whitespace).next().unwrap_or_default().to_ascii_lowercase();
    let name = name.strip_prefix("data-").unwrap_or(&name);
    let value = &written[start + 1..];
    let is = |parts: &[&str]| parts.iter().any(|part| name.contains(part));
    let address = name == "data"
        || is(&["href", "src", "url", "uri", "action", "cite", "background", "poster"]);
    let code = ["javascript", "vbscript", "data"].map(|scheme| Some(scheme.to_owned()));
    if name.starts_with("on")
        || is(&["style", "srcset", "srcdoc"])
        || (address && code.contains(&scheme(value)))
    {
        Place::Nowhere
    } else if address {
        Place::Address(value)
    } else {
        Place::Text
    }
}

/// What an address may hold as it is, by RFC 3986.
const ADDRESS: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');
const PARAMETER: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

impl Place<'_> {
    fn escape(&self, text: &str) -> String {
        match self {
            Self::Text => escaped(text),
            Self::Address(before) if before.contains(['?', '#']) => {
                utf8_percent_encode(text, PARAMETER).to_string()
            }
            // A scheme the template spells out is its author's to choose.
            Self::Address(before)
                if scheme(before).is_none() && runs(&format!("{before}{text}")) =>
            {
                format!("#{UNSAFE}")
            }
            Self::Address(_) => escaped(&utf8_percent_encode(text, ADDRESS).to_string()),
            Self::Nowhere => UNSAFE.into(),
        }
    }
}

/// Whether opening an address may do more than go somewhere.
fn runs(address: &str) -> bool {
    scheme(address).is_some_and(|scheme| !["http", "https", "mailto"].contains(&&*scheme))
}

fn scheme(address: &str) -> Option<String> {
    let (scheme, _) = address.split_once(':')?;
    (!scheme.contains(['/', '?', '#'])).then(|| scheme.trim().to_ascii_lowercase())
}

fn escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&#34;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn values() -> Value {
        json!({
            "Email": "ada@x.test", "Token": "123456", "SiteURL": "https://x.test",
            "RedirectTo": "https://x.test/a?b=c&d=é",
            "Data": {
                "name": "O'Br<b>\"&", "script": "javascript:alert(1)", "java": "java", "rest": "script:x",
                "n": 5, "none": 0, "yes": true, "empty": "", "list": [], "map": { "a": [1] },
            },
        })
    }

    fn html(source: &str) -> String {
        Template::html(source).unwrap().render(&values())
    }

    #[test]
    fn shows_values_and_chooses() {
        for (source, expected) in [
            ("{{ .Email }} {{.Token}}", "ada@x.test 123456"),
            ("[{{ .Data.nobody.home }}{{ .Data.empty }}]", "[]"),
            ("{{ .Data.n }} {{ .Data.yes }} {{ .Data.map.a }}", "5 true [1]"),
            ("a {{- .Token -}} b {{ .Token -}}\n", "a123456b 123456"),
            ("a{{/* note */}}b<!-- {{ .Nothing }} -->c<!-- d", "abc"),
            (
                "{{ if .Data.yes }}y{{ end }}{{ if .Data.none }}n{{ end }}{{ if .Data.nobody }}n{{ end }}",
                "y",
            ),
            ("{{ if .Data.list }}l{{ else if .Data.map }}m{{ else }}e{{ end }}", "m"),
            ("{{ if .Data.empty }}a{{ else }}{{ if .Data.n }}b{{ end }}{{ end }}", "b"),
            ("{{ if eq .Data.n 4 5 }}a{{ end }}{{ if ne .Token \"1\\\"\" }}b{{ end }}", "ab"),
            ("{{ if and .Data.yes (not .Data.list) }}a{{ end }}", "a"),
            (
                "{{ or .Data.empty .Data.none \"some one\" }} {{ and .Data.n .Token }}",
                "some one 123456",
            ),
            ("{{ or .Data.empty .Data.list }}{{ and .Data.empty 1 }}", "[]"),
        ] {
            assert_eq!(html(source), expected, "{source}");
        }
    }

    #[test]
    fn escapes_a_value_for_where_it_stands() {
        for (source, expected) in [
            ("{{ .Data.name }}", "O&#39;Br&lt;b&gt;&#34;&amp;"),
            (
                "1 < 2 <p title = '{{ .Data.name }}'>",
                "1 < 2 <p title = 'O&#39;Br&lt;b&gt;&#34;&amp;'>",
            ),
            ("<a href=\"{{ .RedirectTo }}\">", "<a href=\"https://x.test/a?b=c&amp;d=%C3%A9\">"),
            (
                "<a class=\"b\" HREF = \"{{ .SiteURL }}/c?n={{ .RedirectTo }}\">",
                "<a class=\"b\" HREF = \"https://x.test/c?n=https%3A%2F%2Fx.test%2Fa%3Fb%3Dc%26d%3D%C3%A9\">",
            ),
            ("<a href='{{ .Data.script }}'>", "<a href='#ZgotmplZ'>"),
            ("<a href='{{ .Data.java }}{{ .Data.rest }}'>", "<a href='java#ZgotmplZ'>"),
            ("<a href='/x/{{ .Data.script }}'>", "<a href='/x/javascript:alert(1)'>"),
            ("<a href='myapp://confirm/{{ .Token }}'>", "<a href='myapp://confirm/123456'>"),
            ("<style><!-- a {} --></style>{{ .Token }}", "<style><!-- a {} --></style>123456"),
            ("<p title='data: {{ .Token }}'>", "<p title='data: 123456'>"),
            ("<b data-src='{{ .Data.script }}'>", "<b data-src='#ZgotmplZ'>"),
            ("<script>a > b</script><i>{{ .Data.n }}</i>", "<script>a > b</script><i>5</i>"),
        ] {
            assert_eq!(html(source), expected, "{source}");
        }
        let plain = Template::plain("Hi {{ .Data.name }}").unwrap();
        assert_eq!(plain.render(&values()), "Hi O'Br<b>\"&");
        // A tag only one way through the conditions leaves open.
        let torn = "<a {{ if .Data.none }}title=\"{{ end }}{{ .Token }}\">";
        assert_eq!(html(torn), "<a ZgotmplZ\">");
    }

    #[test]
    fn refuses_what_it_cannot_read_or_make_safe() {
        for source in [
            "{{ .Email",
            "{{ }}",
            "{{ .Emial }}",
            "{{ .Email.x }}",
            "{{ range .Data }}",
            "{{ printf \"a\" }}",
            "{{ if .Email }}",
            "{{ end }}",
            "{{ else }}",
            "{{ if eq .Email }}a{{ end }}",
            "{{ (.Email }}",
            "{{ \"open }}",
            "{{ .Email .Token }}",
            "{{ if .Email }}a{{ else }}b{{ else }}c{{ end }}",
            "{{ if .Email }}a{{ else unless }}b{{ end }}",
            "{{ if and }}a{{ end }}",
            "<a href={{ .Email }}>",
            "<{{ .Email }}>",
            "<script>{{ .Email }}</script>",
            "<style>a{}{{ .Email }}</style>",
            "<p style='{{ .Email }}'>",
            "<p onclick='{{ .Email }}'>",
            "<a href='javascript:open(\"{{ .Token }}\")'>",
            "<!-- {{ if .Data.none }} -->HIDDEN<!-- {{- end }} -->",
            "{{ if .Email }}a{{ else }}<script>{{ .Email }}{{ end }}",
        ] {
            assert!(Template::html(source).is_err(), "{source}");
        }
    }
}
