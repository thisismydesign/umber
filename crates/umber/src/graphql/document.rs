//! What a request asks: its operation with fragments, directives and variables resolved, and values checked against
//! the types that take them.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

use graphql_parser::query::{
    Definition, Directive, FragmentDefinition, OperationDefinition, Selection, SelectionSet,
    TypeCondition, Value as Literal, VariableDefinition,
};
use serde_json::Value;

use super::Refusal;
use super::schema::{DIRECTION, FILTER_IS, Field, Input, Named, Scalar, Schema, Type};

pub type Set<'d> = SelectionSet<'d, &'d str>;
type Parsed<'d> = graphql_parser::query::Document<'d, &'d str>;

/// A field as asked, under one response key. Points into the request, however often fragments repeat it.
#[derive(Clone)]
pub struct Asked<'d> {
    pub name: &'d str,
    alias: Option<&'d str>,
    pub arguments: &'d [(&'d str, Literal<'d, &'d str>)],
    /// One for each time it was asked for.
    pub selected: Vec<&'d Set<'d>>,
}

pub struct Document<'d> {
    fragments: HashMap<&'d str, &'d FragmentDefinition<'d, &'d str>>,
    variables: &'d Value,
    declared: HashMap<&'d str, &'d VariableDefinition<'d, &'d str>>,
    pub budget: Budget,
    fields: Known<Field>,
    inputs: Known<Input>,
}

/// The first of a name counts.
fn by_name<'d>(
    declared: &'d [VariableDefinition<'d, &'d str>],
) -> HashMap<&'d str, &'d VariableDefinition<'d, &'d str>> {
    declared.iter().rev().map(|each| (each.name, each)).collect()
}

/// What a schema says of types, worked out once for a request.
type Known<T> = RefCell<HashMap<Named, Rc<Vec<T>>>>;

/// How deep a selection's fields go, and how many fragments lead to each other there.
#[derive(Clone, Copy)]
struct Size {
    depth: usize,
    spreads: usize,
}

type Sizes<'d> = HashMap<&'d str, Option<Size>>;

pub enum Operation<'d> {
    Query(&'d Set<'d>),
    Mutation(&'d Set<'d>),
}

/// How deep fields may nest, as pg_graphql has it.
const MAX_DEPTH: usize = 32;
/// How deep fragments may spread others, which takes no more than a line each.
const MAX_SPREADS: usize = 100;
/// Bytes of a request's text, of which the parser makes some two hundred times as many.
const MAX_TEXT: usize = 200_000;
/// How long a request may take to be understood, apart from what the database does.
const MAX_TIME: Duration = Duration::from_secs(2);

/// What a request may still cost. All it repeats, copies and has written draws on this, so that no way to multiply
/// what a small one holds goes past it.
pub struct Budget {
    left: Cell<usize>,
    until: Instant,
}

impl Budget {
    const ALL: usize = 20_000_000;
    pub const FIELD: usize = 2_000;
    /// A collection or a record, which the database looks up.
    pub const LOOKUP: usize = 40_000;
    const VALUE: usize = 80;
    /// A byte of SQL, or of a refusal.
    pub const SQL: usize = 12;

    fn new() -> Self {
        Self { left: Cell::new(Self::ALL), until: Instant::now() + MAX_TIME }
    }

    pub fn spend(&self, cost: usize) -> Result<(), Refusal> {
        let left = self.left.get().checked_sub(cost).filter(|_| Instant::now() < self.until);
        self.left.set(left.ok_or_else(|| Refusal::new("The request asks for too much"))?);
        Ok(())
    }

    /// Pays for a piece of a statement, each time it becomes part of a larger one.
    pub fn sql(&self, sql: String) -> Result<String, Refusal> {
        self.spend(sql.len() * Self::SQL)?;
        Ok(sql)
    }
}

pub fn parse(text: &str) -> Result<Parsed<'_>, Refusal> {
    if text.len() > MAX_TEXT {
        let message =
            format!("The query is longer than {MAX_TEXT} bytes; variables may hold what is long");
        return Err(Refusal::new(message));
    }
    // It cuts some strings in the middle of a character.
    let parsed = std::panic::catch_unwind(|| graphql_parser::query::parse_query::<&str>(text));
    let parsed = parsed.map_err(|_| Refusal::new("query parse error: a string cannot be read"))?;
    parsed.map_err(|error| Refusal::new(error.to_string()))
}

impl<'d> Document<'d> {
    pub fn read(
        parsed: &'d Parsed<'d>,
        variables: &'d Value,
        name: Option<&str>,
    ) -> Result<(Self, Operation<'d>), Refusal> {
        if !variables.is_object() {
            return Err(Refusal::new("variables must be an object"));
        }
        let mut fragments = HashMap::new();
        let mut operations = vec![];
        for definition in &parsed.definitions {
            match definition {
                Definition::Fragment(fragment) => {
                    fragments.entry(fragment.name).or_insert(fragment);
                }
                Definition::Operation(operation) => operations.push(operation),
            }
        }
        let names: Vec<_> = operations.iter().map(|each| operation_name(each)).collect();
        if names.len() > 1 && names.contains(&None) {
            let message = "Anonymous operations must be the only defined operation";
            return Err(Refusal::new(message));
        }
        if names.iter().collect::<HashSet<_>>().len() != names.len() {
            return Err(Refusal::new("Operation names must be unique"));
        }
        let wanted = match name {
            None if names.len() == 1 => Some(0),
            name => names.iter().position(|each| *each == name),
        };
        let mut document = Self {
            fragments,
            variables,
            declared: HashMap::new(),
            budget: Budget::new(),
            fields: Known::default(),
            inputs: Known::default(),
        };
        let mut sizes = HashMap::new();
        for name in document.fragments.keys() {
            document.fragment_size(name, &mut sizes, 0)?;
        }
        let wanted = wanted.ok_or_else(|| Refusal::new("Operation not found"))?;
        let operation = match operations[wanted] {
            OperationDefinition::SelectionSet(set) => Operation::Query(set),
            OperationDefinition::Query(query) => {
                document.declared = by_name(&query.variable_definitions);
                Operation::Query(&query.selection_set)
            }
            OperationDefinition::Mutation(mutation) => {
                document.declared = by_name(&mutation.variable_definitions);
                Operation::Mutation(&mutation.selection_set)
            }
            OperationDefinition::Subscription(_) => {
                return Err(Refusal::new("Subscriptions are not supported"));
            }
        };
        let (Operation::Query(set) | Operation::Mutation(set)) = &operation;
        if document.size(set, &mut sizes, 0)?.depth > MAX_DEPTH {
            return Err(Refusal::new(format!(
                "Query selection depth exceeds the maximum allowed depth of {MAX_DEPTH}"
            )));
        }
        Ok((document, operation))
    }

    /// How deep a selection goes; `spreads` fragments led here.
    fn size(&self, set: &Set<'d>, known: &mut Sizes<'d>, spreads: usize) -> Result<Size, Refusal> {
        let mut size = Size { depth: 1, spreads: 0 };
        for selection in &set.items {
            let inner = match selection {
                Selection::Field(field) => {
                    let inner = self.size(&field.selection_set, known, spreads)?;
                    Size { depth: inner.depth + 1, ..inner }
                }
                Selection::FragmentSpread(spread) => {
                    self.fragment_size(spread.fragment_name, known, spreads + 1)?
                }
                Selection::InlineFragment(inline) => {
                    self.size(&inline.selection_set, known, spreads)?
                }
            };
            size.depth = size.depth.max(inner.depth);
            size.spreads = size.spreads.max(inner.spreads);
        }
        Ok(size)
    }

    /// Visits each fragment once. None is one being visited, so meeting it again is a cycle.
    fn fragment_size(
        &self,
        name: &str,
        known: &mut Sizes<'d>,
        spreads: usize,
    ) -> Result<Size, Refusal> {
        let Some(fragment) = self.fragments.get(name) else {
            return Ok(Size { depth: 0, spreads: 0 });
        };
        let size = match known.get(name) {
            Some(Some(size)) => *size,
            Some(None) => return Err(Refusal::new("Found a cycle between fragments")),
            None if spreads > MAX_SPREADS => return Err(too_many_spreads()),
            None => {
                known.insert(fragment.name, None);
                let inner = self.size(&fragment.selection_set, known, spreads)?;
                let size = Size { spreads: inner.spreads + 1, ..inner };
                known.insert(fragment.name, Some(size));
                size
            }
        };
        // Those it leads to may have been visited before.
        if spreads + size.spreads > MAX_SPREADS + 1 { Err(too_many_spreads()) } else { Ok(size) }
    }

    pub fn fields(&self, schema: &Schema, named: Named) -> Rc<Vec<Field>> {
        let mut fields = self.fields.borrow_mut();
        fields.entry(named).or_insert_with(|| schema.fields(named).into()).clone()
    }

    pub fn inputs(&self, schema: &Schema, named: Named) -> Rc<Vec<Input>> {
        let mut inputs = self.inputs.borrow_mut();
        inputs.entry(named).or_insert_with(|| schema.inputs(named).into()).clone()
    }

    /// The fields selected on the type called `on`, each response key once.
    pub fn select(&self, sets: &[&'d Set<'d>], on: &str) -> Result<Vec<Asked<'d>>, Refusal> {
        let mut selected = vec![];
        for set in sets {
            self.collect(set, on, &mut selected)?;
        }
        let mut merged: Vec<Asked<'d>> = vec![];
        let mut places = HashMap::new();
        for field in selected {
            let place = *places.entry(key(&field)).or_insert(merged.len());
            let Some(first) = merged.get_mut(place) else {
                merged.push(field);
                continue;
            };
            if first.name != field.name {
                let message = format!("Fields `{}` and `{}` are different", field.name, first.name);
                return Err(Refusal::new(message));
            }
            let same = std::ptr::eq(first.arguments, field.arguments) || {
                // Each is looked for among the others, and then compared whole.
                self.budget.spend(first.arguments.len() * field.arguments.len())?;
                field.arguments.iter().try_for_each(|(_, value)| self.weigh(value))?;
                first.arguments.len() == field.arguments.len()
                    && first.arguments.iter().all(|each| field.arguments.contains(each))
            };
            if !same {
                let name = field.name;
                let message = format!("Two fields named `{name}` have different arguments");
                return Err(Refusal::new(message));
            }
            first.selected.extend(field.selected);
        }
        Ok(merged)
    }

    fn collect(
        &self,
        set: &'d Set<'d>,
        on: &str,
        into: &mut Vec<Asked<'d>>,
    ) -> Result<(), Refusal> {
        for selection in &set.items {
            // What is skipped or merged away has taken its time too.
            self.budget.spend(Budget::FIELD)?;
            let directives = match selection {
                Selection::Field(field) => &field.directives,
                Selection::FragmentSpread(spread) => &spread.directives,
                Selection::InlineFragment(inline) => &inline.directives,
            };
            if self.skips(directives)? {
                continue;
            }
            match selection {
                Selection::Field(field) => into.push(Asked {
                    name: field.name,
                    alias: field.alias,
                    arguments: &field.arguments,
                    selected: vec![&field.selection_set],
                }),
                Selection::FragmentSpread(spread) => {
                    let name = spread.fragment_name;
                    let fragment = self.fragments.get(name);
                    let fragment = fragment.filter(|each| is_on(&each.type_condition, on));
                    let fragment = fragment.ok_or_else(|| {
                        Refusal::new(format!("no fragment named {name} on type {on}"))
                    })?;
                    self.collect(&fragment.selection_set, on, into)?;
                }
                Selection::InlineFragment(inline) => {
                    if inline.type_condition.as_ref().is_none_or(|condition| is_on(condition, on)) {
                        self.collect(&inline.selection_set, on, into)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Pays for looking at all there is to a value.
    fn weigh(&self, literal: &Literal<'d, &'d str>) -> Result<(), Refusal> {
        let size = match literal {
            Literal::String(text) => text.len(),
            Literal::List(items) => {
                items.iter().try_for_each(|item| self.weigh(item))?;
                0
            }
            Literal::Object(fields) => {
                fields.values().try_for_each(|value| self.weigh(value))?;
                0
            }
            _ => 0,
        };
        self.budget.spend(Budget::VALUE + size)
    }

    fn skips(&self, directives: &[Directive<'d, &'d str>]) -> Result<bool, Refusal> {
        for directive in directives {
            let name = directive.name;
            let skipped_if = match name {
                "skip" => true,
                "include" => false,
                _ => return Err(Refusal::new(format!("Unknown directive {name}"))),
            };
            let [(argument, value)] = directive.arguments.as_slice() else {
                return Err(Refusal::new(format!("Incorrect arguments to directive @{name}")));
            };
            if *argument != "if" {
                return Err(Refusal::new(format!("Unknown argument to @{name}: {argument}")));
            }
            let value = match value {
                Literal::Boolean(value) => Some(*value),
                Literal::Variable(variable) => {
                    let value = self.variables[*variable].as_bool().ok_or_else(|| {
                        Refusal::new(format!("Value for \"if\" in @{name} directive is required"))
                    })?;
                    Some(value)
                }
                _ => None,
            };
            if value == Some(skipped_if) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// An argument's value, checked against the type that takes it.
    pub fn argument(
        &self,
        schema: &Schema,
        asked: &Asked<'d>,
        name: &str,
        type_: &Type,
    ) -> Result<Given, Refusal> {
        let given = match asked.arguments.iter().find(|(given, _)| *given == name) {
            Some((_, value)) => self.value(value)?,
            None => Given::Absent,
        };
        given.checked(self, schema, type_)
    }

    pub fn value(&self, literal: &Literal<'d, &'d str>) -> Result<Given, Refusal> {
        self.budget.spend(Budget::VALUE)?;
        Ok(match literal {
            Literal::Null => Given::Null,
            Literal::Boolean(value) => Given::Bool(*value),
            Literal::Int(value) => {
                Given::Int(value.as_i64().ok_or_else(|| Refusal::new("Invalid Int input"))?)
            }
            Literal::Float(value) => Given::Float(*value),
            Literal::String(value) => {
                self.budget.spend(value.len())?;
                Given::Text(value.clone())
            }
            Literal::Enum(value) => Given::Text((*value).into()),
            Literal::List(items) => {
                Given::List(items.iter().map(|item| self.value(item)).collect::<Result<_, _>>()?)
            }
            Literal::Object(fields) => {
                let fields =
                    fields.iter().map(|(name, each)| Ok(((*name).into(), self.value(each)?)));
                Given::Object(fields.collect::<Result<_, Refusal>>()?)
            }
            Literal::Variable(name) => match self.variables.get(*name) {
                Some(value) => self.given(value)?,
                None => {
                    let declared = self.declared.get(name);
                    match declared.and_then(|each| each.default_value.as_ref()) {
                        Some(default) => self.value(default)?,
                        None => Given::Absent,
                    }
                }
            },
        })
    }

    /// A value from JSON, such as a variable's, each time it is used.
    pub fn given(&self, value: &Value) -> Result<Given, Refusal> {
        self.budget.spend(Budget::VALUE)?;
        Ok(match value {
            Value::Null => Given::Null,
            Value::Bool(value) => Given::Bool(*value),
            Value::Number(number) => match number.as_i64() {
                Some(whole) => Given::Int(whole),
                None => Given::Float(number.as_f64().unwrap_or_default()),
            },
            Value::String(text) => {
                self.budget.spend(text.len())?;
                Given::Text(text.clone())
            }
            Value::Array(items) => {
                Given::List(items.iter().map(|item| self.given(item)).collect::<Result<_, _>>()?)
            }
            Value::Object(fields) => {
                let fields = fields.iter().map(|(name, each)| {
                    self.budget.spend(name.len())?;
                    Ok((name.clone(), self.given(each)?))
                });
                Given::Object(fields.collect::<Result<_, Refusal>>()?)
            }
        })
    }
}

fn too_many_spreads() -> Refusal {
    Refusal::new(format!("Fragments lead to others more than {MAX_SPREADS} times over"))
}

fn is_on<'a>(condition: &TypeCondition<'a, &'a str>, name: &str) -> bool {
    let TypeCondition::On(on) = condition;
    *on == name
}

fn operation_name<'a>(operation: &OperationDefinition<'a, &'a str>) -> Option<&'a str> {
    match operation {
        OperationDefinition::Query(query) => query.name,
        OperationDefinition::Mutation(mutation) => mutation.name,
        _ => None,
    }
}

/// What an answer calls a field.
pub fn key<'a>(asked: &Asked<'a>) -> &'a str {
    asked.alias.unwrap_or(asked.name)
}

/// A value somebody gave, or a variable they did not.
#[derive(Clone, Debug, PartialEq)]
pub enum Given {
    Absent,
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    List(Vec<Given>),
    Object(Vec<(String, Given)>),
}

impl Given {
    pub fn is_nothing(&self) -> bool {
        matches!(self, Self::Absent | Self::Null)
    }

    /// As `type_` takes it: a single value is a list of one where a list is wanted, and an enum's labels are the
    /// database's.
    fn checked(self, document: &Document, schema: &Schema, type_: &Type) -> Result<Self, Refusal> {
        let named = match type_ {
            Type::Required(inner) => {
                let given = self.checked(document, schema, inner)?;
                return match given.is_nothing() {
                    true => Err(Refusal::new("Invalid input for NonNull type")),
                    false => Ok(given),
                };
            }
            Type::List(inner) => {
                return match self {
                    Self::List(items) => {
                        let items =
                            items.into_iter().map(|item| item.checked(document, schema, inner));
                        Ok(Self::List(items.collect::<Result<_, _>>()?))
                    }
                    given if given.is_nothing() => Ok(given),
                    one => Ok(Self::List(vec![one.checked(document, schema, inner)?])),
                };
            }
            Type::Named(named) => *named,
        };
        if self.is_nothing() {
            return Ok(self);
        }
        let wrong = || Refusal::new(format!("Invalid input for {} type", schema.name(named)));
        match (named, self) {
            (Named::Scalar(scalar), given) => given.checked_as(scalar),
            (Named::Enum(at), Self::Text(text)) => {
                let each = schema.enumeration(at);
                let labels = each.labels.iter().flatten();
                let mut labels = labels
                    .filter(|label| *each.settings.mappings.get(*label).unwrap_or(label) == text);
                Ok(Self::Text(labels.next().ok_or_else(wrong)?.clone()))
            }
            (Named::Fixed(FILTER_IS), Self::Text(text)) => match text.as_str() {
                "NULL" | "NOT_NULL" => Ok(Self::Text(text)),
                _ => Err(wrong()),
            },
            (Named::Fixed(DIRECTION), Self::Text(text)) => match text.as_str() {
                "AscNullsFirst" | "AscNullsLast" | "DescNullsFirst" | "DescNullsLast" => {
                    Ok(Self::Text(text))
                }
                _ => Err(wrong()),
            },
            (Named::Enum(_) | Named::Fixed(_), _) => Err(wrong()),
            (_, Self::Object(fields)) => {
                let inputs = document.inputs(schema, named);
                let find = |name: &str| inputs.iter().rfind(|input| input.name == name);
                let extra: Vec<_> = fields
                    .iter()
                    .map(|(name, _)| name)
                    .filter(|name| find(name).is_none())
                    .collect();
                if !extra.is_empty() {
                    let name = schema.name(named);
                    let message = format!("Input for type {name} contains extra keys {extra:?}");
                    return Err(Refusal::new(message));
                }
                let fields = fields.into_iter().filter_map(|(name, given)| {
                    let checked = given.checked(document, schema, &find(&name)?.type_);
                    Some(checked.map(|given| (name, given)))
                });
                Ok(Self::Object(fields.collect::<Result<_, _>>()?))
            }
            _ => Err(wrong()),
        }
    }

    fn checked_as(self, scalar: Scalar) -> Result<Self, Refusal> {
        let fits = match (scalar, &self) {
            (Scalar::Opaque, _) => true,
            (Scalar::Int, Self::Int(_)) => true,
            (Scalar::Float, Self::Int(_) | Self::Float(_)) => true,
            (Scalar::Boolean, Self::Bool(_)) => true,
            (Scalar::BigInt, Self::Int(_) | Self::Float(_)) => true,
            (Scalar::String(Some(most)), Self::Text(text)) if text.len() as i64 > most.into() => {
                return Err(Refusal::new(format!(
                    "Invalid input for String type. Maximum character length {most}"
                )));
            }
            (Scalar::Int | Scalar::Float | Scalar::Boolean, _) => false,
            (_, Self::Text(_)) => true,
            _ => false,
        };
        let more = if scalar == Scalar::BigFloat { ". String required" } else { "" };
        match fits {
            true => Ok(self),
            false => Err(Refusal::new(format!("Invalid input for {scalar:?} type{more}"))),
        }
    }
}
