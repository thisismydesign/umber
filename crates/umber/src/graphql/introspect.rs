//! `__schema` and `__type`: the schema, described by itself.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use serde::{Deserialize, Serialize};

use super::document::{Asked, Document, Given, Set, key};
use super::schema::{Field, Input, Named, Scalar, Schema, Type};
use super::{MAX_ANSWER, Refusal};

/// Types that are the same in every schema, with the words the GraphQL specification has for its own.
const FIXED: &str = include_str!("fixed.json");

#[derive(Deserialize)]
pub struct Fixed {
    kind: &'static str,
    description: Option<Cow<'static, str>>,
    #[serde(default)]
    fields: Vec<FixedField>,
    #[serde(default)]
    values: Vec<(&'static str, Option<&'static str>)>,
}

#[derive(Deserialize)]
struct FixedField {
    name: &'static str,
    #[serde(rename = "type")]
    type_: &'static str,
    description: Option<&'static str>,
    #[serde(default)]
    args: Vec<FixedField>,
    default: Option<&'static str>,
}

/// Read when somebody asks, which is seldom.
pub fn fixed() -> BTreeMap<&'static str, Fixed> {
    serde_json::from_str(FIXED).expect("it is part of the program")
}

/// `[__Type!]!` as a type.
fn read_type(text: &'static str) -> Type {
    if let Some(inner) = text.strip_suffix('!') {
        return read_type(inner).required();
    }
    if let Some(inner) = text.strip_prefix('[') {
        return Type::List(Box::new(read_type(&inner[..inner.len() - 1])));
    }
    let scalar = Scalar::ALL.into_iter().find(|scalar| scalar.name() == text);
    scalar.map_or(Named::Fixed(text), Named::Scalar).into()
}

/// Introspection of one request. Answers are written as the text they will be sent as.
pub struct Introspection<'a, 'd> {
    schema: &'a Schema,
    document: &'a Document<'d>,
    fixed: BTreeMap<&'static str, Fixed>,
    types: Vec<Named>,
    /// Bytes, in answers before this one.
    written: Cell<usize>,
    /// What each selection comes to, by where it is in the request: the same one is asked of every type and field.
    selected: RefCell<HashMap<Vec<*const Set<'d>>, Rc<Vec<Asked<'d>>>>>,
}

type Written = Result<(), Refusal>;

impl<'a, 'd> Introspection<'a, 'd> {
    pub fn new(schema: &'a Schema, document: &'a Document<'d>) -> Self {
        let types = schema.types();
        Self {
            schema,
            document,
            fixed: fixed(),
            types,
            written: Cell::new(0),
            selected: RefCell::default(),
        }
    }

    /// Whether the database's owner lets this be described.
    fn shows(&self, named: Named) -> bool {
        let origin = self.schema.origin(named);
        origin.is_none_or(|origin| self.schema.catalog.settings(origin).introspection)
    }

    fn select(&self, sets: &[&'d Set<'d>], on: &str) -> Result<Rc<Vec<Asked<'d>>>, Refusal> {
        let place: Vec<_> = sets.iter().map(|set| std::ptr::from_ref(*set)).collect();
        if let Some(selected) = self.selected.borrow().get(&place) {
            return Ok(selected.clone());
        }
        let selected = Rc::new(self.document.select(sets, on)?);
        self.selected.borrow_mut().insert(place, selected.clone());
        Ok(selected)
    }

    /// Answers `asked` with an object on the introspection type called `on`, a field at a time.
    fn object(
        &self,
        out: &mut String,
        asked: &Asked<'d>,
        on: &str,
        answer: impl Fn(&mut String, &Asked<'d>) -> Option<Written>,
    ) -> Written {
        let fits = self.written.get() + out.len() <= MAX_ANSWER;
        fits.then_some(()).ok_or_else(Refusal::too_long)?;
        // Nothing more is asked for, but it takes its time.
        self.document.budget.spend(0)?;
        out.push('{');
        for (at, field) in self.select(&asked.selected, on)?.iter().enumerate() {
            if at > 0 {
                out.push(',');
            }
            write(out, key(field));
            out.push(':');
            match field.name {
                "__typename" => write(out, on),
                _ => answer(out, field).ok_or_else(|| unknown(on, field.name))??,
            }
        }
        out.push('}');
        Ok(())
    }

    fn list<T>(
        &self,
        out: &mut String,
        items: impl IntoIterator<Item = T>,
        each: impl Fn(&mut String, T) -> Written,
    ) -> Written {
        out.push('[');
        for (at, item) in items.into_iter().enumerate() {
            if at > 0 {
                out.push(',');
            }
            each(out, item)?;
        }
        out.push(']');
        Ok(())
    }

    /// What `__schema` or `__type` comes to.
    pub fn answer(&self, asked: &Asked<'d>) -> Result<String, Refusal> {
        let mut out = String::new();
        match asked.name {
            "__schema" => self.schema(&mut out, asked),
            _ => self.type_named(&mut out, asked),
        }?;
        self.written.update(|written| written + out.len());
        Ok(out)
    }

    fn schema(&self, out: &mut String, asked: &Asked<'d>) -> Written {
        self.object(out, asked, "__Schema", |out, field| {
            let root = |out: &mut String, named: Named| self.type_(out, &named.into(), field);
            Some(match field.name {
                "types" => {
                    let types = self.types.iter().filter(|named| self.shows(**named));
                    self.list(out, types, |out, named| root(out, *named))
                }
                "queryType" => root(out, Named::Query),
                "mutationType" if !self.schema.mutation.is_empty() => root(out, Named::Mutation),
                "mutationType" | "subscriptionType" => said(out, ()),
                "directives" => {
                    let names = ["include", "skip"];
                    self.list(out, names, |out, name| self.directive(out, name, field))
                }
                "description" => said(out, "Represents the GraphQL schema of the database"),
                _ => return None,
            })
        })
    }

    fn type_named(&self, out: &mut String, asked: &Asked<'d>) -> Written {
        let text = Type::from(Scalar::String(None));
        let Ok(Given::Text(name)) = self.document.argument(self.schema, asked, "name", &text)
        else {
            return Err(Refusal::new("Internal Error: failed to parse validated name"));
        };
        let mut types = self.types.iter().filter(|named| self.schema.name(**named) == name);
        match types.next_back().filter(|named| self.shows(**named)) {
            Some(named) => self.type_(out, &(*named).into(), asked),
            None => said(out, ()),
        }
    }

    fn type_(&self, out: &mut String, type_: &Type, asked: &Asked<'d>) -> Written {
        let (named, wrapper) = match type_ {
            Type::Named(named) => (Some(*named), None),
            Type::List(inner) => (None, Some(("LIST", inner))),
            Type::Required(inner) => (None, Some(("NON_NULL", inner))),
        };
        self.object(out, asked, "__Type", |out, field| {
            Some(match field.name {
                "kind" => {
                    let kind = named.map(|named| self.kind(named));
                    said(out, kind.or(wrapper.map(|(kind, _)| kind)))
                }
                "name" => said(out, named.map(|named| self.schema.name(named))),
                "description" => said(out, named.and_then(|named| self.description(named))),
                "ofType" => match wrapper {
                    Some((_, inner)) => self.type_(out, inner, field),
                    None => said(out, ()),
                },
                "fields" => match named.and_then(|named| self.fields(named)) {
                    Some(fields) => {
                        self.list(out, &fields, |out, each| self.field(out, each, field))
                    }
                    None => said(out, ()),
                },
                "inputFields" => {
                    let inputs = named.map(|named| self.schema.inputs(named)).unwrap_or_default();
                    match named.filter(|named| self.kind(*named) == "INPUT_OBJECT") {
                        Some(_) => {
                            self.list(out, &inputs, |out, each| self.input(out, each, field))
                        }
                        None => said(out, ()),
                    }
                }
                "interfaces" => {
                    let node = named.filter(|named| match named {
                        Named::Node(at) => self.schema.table(*at).is_identified(),
                        _ => false,
                    });
                    let interface = Named::NodeInterface.into();
                    self.list(out, node, |out, _| self.type_(out, &interface, field))
                }
                "possibleTypes" => match named {
                    Some(Named::NodeInterface) => {
                        let nodes = self.types.iter().filter(|each| matches!(each, Named::Node(_)));
                        self.list(out, nodes, |out, node| self.type_(out, &(*node).into(), field))
                    }
                    _ => said(out, ()),
                },
                "enumValues" => {
                    let values = named.map(|named| self.values(named)).unwrap_or_default();
                    self.list(out, values, |out, (name, about)| {
                        self.value(out, &name, about, field)
                    })
                }
                _ => return None,
            })
        })
    }

    fn kind(&self, named: Named) -> &'static str {
        match named {
            Named::Scalar(_) => "SCALAR",
            Named::Enum(_) => "ENUM",
            Named::Fixed(name) => self.fixed[name].kind,
            Named::NodeInterface => "INTERFACE",
            Named::InsertInput(_)
            | Named::UpdateInput(_)
            | Named::Filter(_)
            | Named::OrderBy(_)
            | Named::ScalarFilter(_)
            | Named::EnumFilter(_)
            | Named::ListFilter(_) => "INPUT_OBJECT",
            _ => "OBJECT",
        }
    }

    fn description(&self, named: Named) -> Option<String> {
        let fixed = match named {
            Named::Scalar(scalar) => self.fixed.get(scalar.name()),
            Named::Fixed(name) => self.fixed.get(name),
            _ => None,
        };
        let fixed = fixed.and_then(|each| each.description.as_ref());
        fixed.map(ToString::to_string).or_else(|| self.schema.description(named))
    }

    fn values(&self, named: Named) -> Vec<(String, Option<&'static str>)> {
        match named {
            Named::Enum(at) => {
                let each = self.schema.enumeration(at);
                let labels = each.labels.iter().flatten();
                let named = labels.map(|label| each.settings.mappings.get(label).unwrap_or(label));
                named.map(|name| (name.clone(), None)).collect()
            }
            Named::Fixed(name) => {
                let values = self.fixed[name].values.iter();
                values.map(|(name, about)| ((*name).into(), *about)).collect()
            }
            _ => vec![],
        }
    }

    /// What nobody may describe is left out, and so are the ways in to introspection itself.
    fn fields(&self, named: Named) -> Option<Vec<Field>> {
        let input = |each: &FixedField| Input {
            name: each.name.into(),
            description: each.description,
            own_description: None,
            type_: read_type(each.type_),
            default: each.default.map(Into::into),
            source: super::schema::Source::Shape,
        };
        let fixed = |each: &FixedField| Field {
            name: each.name.into(),
            description: each.description.map(Into::into),
            type_: read_type(each.type_),
            arguments: each.args.iter().map(input).collect(),
            source: super::schema::Source::Shape,
        };
        let mut fields = match named {
            Named::Fixed(name) => self.fixed[name].fields.iter().map(fixed).collect(),
            _ => self.schema.fields(named),
        };
        fields.retain(|field| self.shows(field.type_.named()));
        matches!(self.kind(named), "OBJECT" | "INTERFACE").then_some(fields)
    }

    fn field(&self, out: &mut String, each: &Field, asked: &Asked<'d>) -> Written {
        self.object(out, asked, "__Field", |out, field| {
            Some(match field.name {
                "name" => said(out, &each.name),
                "description" => said(out, &each.description),
                "args" => {
                    self.list(out, &each.arguments, |out, input| self.input(out, input, field))
                }
                "type" => self.type_(out, &each.type_, field),
                "isDeprecated" => said(out, false),
                "deprecationReason" => said(out, ()),
                _ => return None,
            })
        })
    }

    fn input(&self, out: &mut String, each: &Input, asked: &Asked<'d>) -> Written {
        self.object(out, asked, "__InputValue", |out, field| {
            Some(match field.name {
                "name" => said(out, &each.name),
                "description" => said(out, each.description()),
                "type" => self.type_(out, &each.type_, field),
                "defaultValue" => said(out, &each.default),
                "isDeprecated" => said(out, false),
                "deprecationReason" => said(out, ()),
                _ => return None,
            })
        })
    }

    fn value(
        &self,
        out: &mut String,
        name: &str,
        about: Option<&str>,
        asked: &Asked<'d>,
    ) -> Written {
        self.object(out, asked, "__EnumValue", |out, field| {
            Some(match field.name {
                "name" => said(out, name),
                "description" => said(out, about),
                "isDeprecated" => said(out, false),
                "deprecationReason" => said(out, ()),
                _ => return None,
            })
        })
    }

    fn directive(&self, out: &mut String, name: &str, asked: &Asked<'d>) -> Written {
        let (word, when) = match name {
            "include" => ("included only", "Included when true"),
            _ => ("skipped", "Skipped when true"),
        };
        let about =
            format!("This field or fragment will be {word} when the `if` argument is true.");
        self.object(out, asked, "__Directive", |out, field| {
            Some(match field.name {
                "name" => said(out, name),
                "description" => said(out, &about),
                "locations" => said(out, ["FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"]),
                "args" => {
                    let input = Input {
                        name: "if".into(),
                        description: Some(when),
                        own_description: None,
                        type_: Type::from(Scalar::Boolean).required(),
                        default: None,
                        source: super::schema::Source::Shape,
                    };
                    self.list(out, [input], |out, input| self.input(out, &input, field))
                }
                "isRepeatable" => said(out, false),
                _ => return None,
            })
        })
    }
}

fn write(out: &mut String, value: impl Serialize) {
    out.push_str(&serde_json::to_string(&value).expect("it is a plain value"));
}

fn said(out: &mut String, value: impl Serialize) -> Written {
    write(out, value);
    Ok(())
}

fn unknown(on: &str, field: &str) -> Refusal {
    Refusal::new(match on {
        "__Type" => format!("unknown field on {on}: {field}"),
        "__Field" => format!("unknown field in {on} {field}"),
        "__Directive" => format!("unknown field {field} in {on}"),
        _ => format!("unknown field in {on}: {field}"),
    })
}
