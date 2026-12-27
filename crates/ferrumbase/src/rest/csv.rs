//! Rows as CSV. The engine has a rendering of its own that writes `true` for `t` and pads decimals with zeros, so it is
//! asked for JSON and this writes the rows out.

use serde_json::Value;

/// The rows of a JSON answer, a line each, under a line of their names; nothing when it holds no rows.
pub fn from_json(body: &[u8]) -> Option<String> {
    let rows = match serde_json::from_slice(body).ok()? {
        Value::Array(rows) => rows,
        row => vec![row],
    };
    let Some(first) = rows.first() else { return Some(String::new()) };
    let names: Vec<&String> = first.as_object()?.keys().collect();
    let mut lines = vec![names.iter().map(|name| quoted(name)).collect::<Vec<_>>().join(",")];
    for row in &rows {
        let cells = names.iter().map(|name| quoted(&text(&row[name.as_str()])));
        lines.push(cells.collect::<Vec<_>>().join(","));
    }
    Some(lines.join("\n"))
}

/// As PostgreSQL writes it where that is plain; a list or an object stays JSON.
fn text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(true) => "t".into(),
        Value::Bool(false) => "f".into(),
        Value::String(text) => text.clone(),
        Value::Number(number) => {
            let number = number.to_string();
            // Zeros the driver pads a decimal with.
            match number.contains('.') && !number.contains(['e', 'E']) {
                true => number.trim_end_matches('0').trim_end_matches('.').into(),
                false => number,
            }
        }
        nested => nested.to_string(),
    }
}

fn quoted(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r', '\\']) || text.trim() != text {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_whatever_would_break_a_line() {
        let body = br#"[{"a,b":"x","n":12.5000,"z":100,"e":1e30,"t":true,"f":false,"j":{"k":[1,2]},"o":null},
                        {"a,b":"say \"hi\"\n","n":4.0000," ":1}]"#;
        let expected = "\"a,b\",n,z,e,t,f,j,o\n\
                        x,12.5,100,1e+30,t,f,\"{\"\"k\"\":[1,2]}\",\n\
                        \"say \"\"hi\"\"\n\",4,,,,,,";
        assert_eq!(from_json(body).unwrap(), expected);
        assert_eq!(from_json(b"[]").unwrap(), "");
        assert_eq!(from_json(br#"{"a":1}"#).unwrap(), "a\n1");
        assert!(from_json(b"3").is_none() && from_json(b"nope").is_none());
    }
}
