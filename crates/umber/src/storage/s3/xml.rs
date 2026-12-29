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

/// An element of a request.
#[derive(Default)]
pub struct Node {
    pub name: String,
    pub text: String,
    pub within: Vec<Node>,
}

/// How deep anything asked for here goes. What is deeper is not looked at.
const DEEP: usize = 5;

pub fn malformed() -> StorageError {
    let message =
        "The XML you provided was not well-formed or did not validate against our published schema";
    StorageError::s3(400, "MalformedXML", message)
}

/// A request's root, which MUST have this name.
pub fn tree(text: &[u8], root: &str) -> Result<Node, StorageError> {
    let mut reader = Reader::from_str(std::str::from_utf8(text).map_err(|_| malformed())?);
    reader.config_mut().expand_empty_elements = true;
    // What is open, below a document that holds the root.
    let mut open = vec![Node::default()];
    loop {
        let last = open.last_mut().ok_or_else(malformed)?;
        match reader.read_event().map_err(|_| malformed())? {
            Event::Start(tag) => {
                let name = tag.local_name().as_ref().to_owned();
                open.push(Node { name, ..Node::default() });
            }
            Event::End(_) => {
                let depth = open.len();
                let done = open.pop().ok_or_else(malformed)?;
                if let Some(parent) = open.last_mut().filter(|_| depth <= DEEP) {
                    parent.within.push(done);
                }
            }
            Event::Text(text) => last.text += &text.xml10_content(),
            Event::GeneralRef(entity) => {
                let c = entity.resolve_char_ref().map_err(|_| malformed())?;
                let known =
                    quick_xml::escape::resolve_predefined_entity(&entity).map(str::to_owned);
                last.text += &c.map(String::from).or(known).ok_or_else(malformed)?;
            }
            // Anything else a document may hold, one of these has no use for.
            Event::DocType(_) | Event::CData(_) => return Err(malformed()),
            Event::Eof if open.len() == 1 => {
                let first = open.remove(0).within.into_iter().next();
                return first.filter(|it| it.name == root).ok_or_else(malformed);
            }
            Event::Eof => return Err(malformed()),
            _ => {}
        }
    }
}

type Fields = Vec<(String, String)>;

/// What a request's root says of itself, and its elements named `item`, each as what its own children say. Nothing
/// deeper is looked at.
pub fn read(text: &[u8], root: &str, item: &str) -> Result<(Fields, Vec<Fields>), StorageError> {
    let fields = |nodes: Vec<Node>| nodes.into_iter().map(|it| (it.name, it.text)).collect();
    let (items, own) =
        tree(text, root)?.within.into_iter().partition::<Vec<_>, _>(|it| it.name == item);
    Ok((fields(own), items.into_iter().map(|it| fields(it.within)).collect()))
}
