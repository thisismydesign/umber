use quick_xml::Reader;
use quick_xml::events::Event;

use super::super::error::StorageError;

/// An answer in the making.
pub struct Xml(String);

impl Xml {
    pub fn new(root: &str) -> Self {
        // Of a refusal in a namespace the aws CLI understands nothing.
        let space = match root {
            "Error" => "",
            _ => " xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"",
        };
        let head = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;
        Self(format!("{head}<{root}{space}>"))
    }

    pub fn tag(&mut self, name: &str, value: impl std::fmt::Display) -> &mut Self {
        self.open(name).text(&value.to_string()).close(name)
    }

    pub fn open(&mut self, name: &str) -> &mut Self {
        self.0 += &format!("<{name}>");
        self
    }

    pub fn close(&mut self, name: &str) -> &mut Self {
        self.0 += &format!("</{name}>");
        self
    }

    pub fn text(&mut self, text: &str) -> &mut Self {
        for c in text.chars() {
            match c {
                '&' => self.0 += "&amp;",
                '<' => self.0 += "&lt;",
                '>' => self.0 += "&gt;",
                '\r' => self.0 += "&#13;",
                // XML has no way to say these at all.
                c if c.is_control() && c != '\n' && c != '\t' => {}
                c => self.0.push(c),
            }
        }
        self
    }

    pub fn end(mut self, root: &str) -> String {
        self.close(root);
        self.0
    }
}

type Fields = Vec<(String, String)>;

/// What a request's root says of itself, and its elements named `item`, each as what its own children say. Nothing
/// deeper is looked at.
pub fn read(text: &[u8], root: &str, item: &str) -> Result<(Fields, Vec<Fields>), StorageError> {
    let malformed = || {
        let message = "The XML you provided was not well-formed or did not validate against our published schema";
        StorageError::s3(400, "MalformedXML", message)
    };
    let mut reader = Reader::from_str(std::str::from_utf8(text).map_err(|_| malformed())?);
    reader.config_mut().expand_empty_elements = true;
    let (mut own, mut items, mut rooted) = (vec![], vec![], false);
    let mut path = Vec::<String>::new();
    loop {
        match reader.read_event().map_err(|_| malformed())? {
            Event::Start(tag) => {
                path.push(tag.local_name().as_ref().to_owned());
                rooted |= path == [root];
                match path.len() {
                    2 if path[1] == item => items.push(vec![]),
                    2 => own.push((path[1].clone(), String::new())),
                    3 if path[1] == item => {
                        let item = items.last_mut().ok_or_else(malformed)?;
                        item.push((path[2].clone(), String::new()));
                    }
                    _ => {}
                }
            }
            Event::End(_) => drop(path.pop()),
            Event::Text(text) => {
                add(&path, item, &mut own, &mut items, &text.xml10_content());
            }
            Event::GeneralRef(entity) => {
                let c = entity.resolve_char_ref().map_err(|_| malformed())?;
                let known =
                    quick_xml::escape::resolve_predefined_entity(&entity).map(str::to_owned);
                let text = c.map(String::from).or(known).ok_or_else(malformed)?;
                add(&path, item, &mut own, &mut items, &text);
            }
            // Anything else a document may hold, one of these has no use for.
            Event::DocType(_) | Event::CData(_) => return Err(malformed()),
            Event::Eof if rooted && path.is_empty() => return Ok((own, items)),
            Event::Eof => return Err(malformed()),
            _ => {}
        }
    }
}

fn add(path: &[String], item: &str, own: &mut Fields, items: &mut [Fields], text: &str) {
    let field = match path {
        [_, of, _] if of == item => items.last_mut().and_then(|fields| fields.last_mut()),
        [_, of] if of != item => own.last_mut(),
        _ => None,
    };
    if let Some((_, value)) = field {
        *value += text;
    }
}
