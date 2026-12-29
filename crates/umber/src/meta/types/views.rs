//! What the columns of views show, read from the parse trees PostgreSQL keeps of their queries.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::iter::Peekable;

use serde::Deserialize;

#[derive(Deserialize)]
pub struct View {
    pub id: u32,
    pub schema: String,
    pub name: String,
    /// Or only used by one that is.
    pub wanted: bool,
    pub columns: BTreeMap<i16, String>,
    definition: String,
    /// Other views it reads.
    reads: Vec<u32>,
    /// The columns it reads that hold no null, by table.
    firm: Vec<(u32, i16)>,
}

/// A column of a view, and the table and column it shows.
type Target = (i16, u32, i16);

pub struct Views<'a> {
    pub all: Vec<(&'a View, Vec<Target>)>,
    firm: HashMap<u32, HashSet<i16>>,
}

impl<'a> Views<'a> {
    pub fn new(views: &'a [View]) -> Self {
        let trees: HashMap<_, _> =
            views.iter().map(|view| (view.id, (view, Node::read(&view.definition)))).collect();
        let targets: HashMap<_, _> = trees
            .iter()
            .filter(|(_, (view, _))| view.wanted)
            .map(|(id, (_, tree))| (*id, targets(query(tree))))
            .collect();
        let wanted = views.iter().filter(|view| view.wanted);
        let all = wanted.map(|view| (view, origins(view.id, &targets))).collect();
        let mut firm = HashMap::new();
        for view in inner_first(views) {
            settle(view, &trees, &mut firm);
        }
        Self { all, firm }
    }

    /// Whether a view's column cannot be null.
    pub fn is_firm(&self, view: u32, column: i16) -> bool {
        self.firm.get(&view).is_some_and(|columns| columns.contains(&column))
    }
}

/// What the columns of `view` show, also through other views.
fn origins(view: u32, targets: &HashMap<u32, Vec<Target>>) -> Vec<Target> {
    let mut found = targets[&view].clone();
    let mut last = 0;
    // No chain of views is longer than there are views, unless it goes round.
    for _ in targets {
        let through = found[last..].iter().flat_map(|(shown, table, column)| {
            let inner = targets.get(table).into_iter().flatten();
            let inner = inner.filter(move |(inner, _, _)| inner == column);
            inner.map(move |(_, table, column)| (*shown, *table, *column))
        });
        let through: Vec<_> = through.collect();
        last = found.len();
        found.extend(through);
    }
    found
}

/// The first, which is the only one a view has.
fn query<'t, 'a>(tree: &'t Node<'a>) -> &'t Node<'a> {
    tree.items().first().unwrap_or(&Node::Nothing)
}

fn targets(query: &Node) -> Vec<Target> {
    let entries = query.get("targetList").items().iter();
    entries
        .map(|each| (each.number("resno"), each.number("resorigtbl"), each.number("resorigcol")))
        .collect()
}

type Trees<'a> = HashMap<u32, (&'a View, Node<'a>)>;
type Firm = HashMap<u32, HashSet<i16>>;

/// Each view after those it reads. Views can go round, by being replaced; then one of them comes too early.
fn inner_first(views: &[View]) -> Vec<&View> {
    let by_id: HashMap<_, _> = views.iter().map(|view| (view.id, view)).collect();
    let (mut seen, mut sorted) = (HashSet::new(), vec![]);
    // A chain of views can be long, so this keeps its own account of where it is.
    let mut open: Vec<(&View, usize)> = vec![];
    for view in views {
        open.extend(seen.insert(view.id).then_some((view, 0)));
        while let Some((view, next)) = open.last_mut() {
            let Some(id) = view.reads.get(*next) else {
                sorted.extend(open.pop().map(|(view, _)| view));
                continue;
            };
            *next += 1;
            let inner = by_id.get(id).filter(|_| seen.insert(*id));
            open.extend(inner.map(|view| (*view, 0)));
        }
    }
    sorted
}

/// Finds out which columns of `view` cannot be null, knowing it of those it reads.
fn settle(view: &View, trees: &Trees, firm: &mut Firm) {
    let query = query(&trees[&view.id].1);
    if is_combined(query) {
        return;
    }
    let entries = query.get("targetList").items().iter();
    let found = entries
        .filter(|entry| holds(entry.get("expr"), &[query], &Known { view, trees, firm }, MAX_HOPS));
    let found = found.map(|entry| entry.number("resno")).collect();
    firm.insert(view.id, found);
}

struct Known<'a> {
    view: &'a View,
    trees: &'a Trees<'a>,
    firm: &'a Firm,
}

/// How many queries and joins a column is followed through; one that comes from further may be null.
const MAX_HOPS: usize = 100;

/// Its rows come from several queries, or are totals of others.
fn is_combined(query: &Node) -> bool {
    !matches!(query.get("setOperations"), Node::Nothing)
        || !query.get("groupingSets").items().is_empty()
}

/// Kinds of what a query reads from, as PostgreSQL numbers them.
const RELATION: i64 = 0;
const SUBQUERY: i64 = 1;
const JOIN: i64 = 2;
const CTE: i64 = 6;
const GROUP: i64 = 9;

/// Whether `expression`, in the last of the queries in `scope`, always has a value.
fn holds(expression: &Node, scope: &[&Node], known: &Known, hops: usize) -> bool {
    let query = scope[scope.len() - 1];
    let (from, column) = (expression.number::<usize>("varno"), expression.number("varattno"));
    if !expression.is("VAR")
        || expression.number::<u32>("varlevelsup") != 0
        || column <= 0
        || hops == 0
        || is_optional(from, query.get("jointree"), false)
    {
        return false;
    }
    let sources = query.get("rtable").items();
    let source = sources.get(from.wrapping_sub(1)).unwrap_or(&Node::Nothing);
    let nth = |list: &str| source.get(list).items().get(column as usize - 1);
    let selected = |inner: &Node, outer: &[&Node]| {
        let entry = inner.get("targetList").items().iter();
        let entry = entry.into_iter().find(|each| each.number::<i16>("resno") == column);
        let scope = [outer, &[inner]].concat();
        !is_combined(inner)
            && entry.is_some_and(|entry| holds(entry.get("expr"), &scope, known, hops - 1))
    };
    match source.number("rtekind") {
        RELATION => {
            let table = source.number("relid");
            match known.trees.contains_key(&table) {
                true => known.firm.get(&table).is_some_and(|columns| columns.contains(&column)),
                false => known.view.firm.contains(&(table, column)),
            }
        }
        SUBQUERY => selected(source.get("subquery"), scope),
        // Each has one of the two; PostgreSQL 18 brought the latter.
        JOIN | GROUP => nth("joinaliasvars")
            .or(nth("groupexprs"))
            .is_some_and(|each| holds(each, scope, known, hops - 1)),
        CTE => {
            let outer = &scope[..scope.len() - source.number::<usize>("ctelevelsup")];
            let name = source.get("ctename").word();
            let named = outer[outer.len() - 1].get("cteList").items().iter();
            let named = named.into_iter().find(|each| each.get("ctename").word() == name);
            named.is_some_and(|each| {
                each.get("cterecursive").word() != "true" && selected(each.get("ctequery"), outer)
            })
        }
        _ => false,
    }
}

/// Whether an outer join leaves what is at `at` out for some rows.
fn is_optional(at: usize, tree: &Node, optional: bool) -> bool {
    if tree.is("RANGETBLREF") {
        return optional && tree.number::<usize>("rtindex") == at;
    }
    if tree.is("JOINEXPR") {
        // Inner, left, full, right.
        let kind = tree.number::<u8>("jointype");
        return optional && tree.number::<usize>("rtindex") == at
            || is_optional(at, tree.get("larg"), optional || matches!(kind, 2 | 3))
            || is_optional(at, tree.get("rarg"), optional || matches!(kind, 1 | 2));
    }
    tree.get("fromlist").items().iter().any(|each| is_optional(at, each, optional))
}

/// A part of a parse tree.
enum Node<'a> {
    Object(&'a str, HashMap<&'a str, Node<'a>>),
    List(Vec<Node<'a>>),
    Word(&'a str),
    Nothing,
}

/// How deep a parse tree is read. Expressions go deeper, but not what this is after.
const MAX_DEPTH: usize = 400;

impl<'a> Node<'a> {
    fn read(text: &'a str) -> Self {
        Self::next(&mut words(text).peekable(), MAX_DEPTH)
    }

    fn next(words: &mut Peekable<impl Iterator<Item = &'a str>>, depth: usize) -> Self {
        match words.next() {
            Some("{" | "(") if depth == 0 => {
                let mut open = 1;
                for word in words {
                    match word {
                        "{" | "(" => open += 1,
                        "}" | ")" => open -= 1,
                        _ => {}
                    }
                    if open == 0 {
                        break;
                    }
                }
                Self::Nothing
            }
            Some("{") => {
                let kind = words.next().unwrap_or_default();
                let mut fields = HashMap::new();
                while let Some(name) = words.next().filter(|word| *word != "}") {
                    let mut value = Self::Nothing;
                    let mut first = true;
                    // Some have more to them than one word, none of which is of interest.
                    while words.peek().is_some_and(|word| *word != "}" && !word.starts_with(':')) {
                        let next = Self::next(words, depth - 1);
                        if std::mem::take(&mut first) {
                            value = next;
                        }
                    }
                    fields.insert(name.trim_start_matches(':'), value);
                }
                Self::Object(kind, fields)
            }
            Some("(") => {
                let mut items = vec![];
                while words.peek().is_some_and(|word| *word != ")") {
                    items.push(Self::next(words, depth - 1));
                }
                words.next();
                Self::List(items)
            }
            None | Some("<>") => Self::Nothing,
            Some(word) => Self::Word(word),
        }
    }

    fn is(&self, name: &str) -> bool {
        matches!(self, Self::Object(kind, _) if *kind == name)
    }

    fn get(&self, field: &str) -> &Self {
        let fields = if let Self::Object(_, fields) = self { Some(fields) } else { None };
        fields.and_then(|fields| fields.get(field)).unwrap_or(&Self::Nothing)
    }

    fn items(&self) -> &[Self] {
        match self {
            Self::List(items) => items,
            _ => &[],
        }
    }

    fn word(&self) -> &str {
        match self {
            Self::Word(word) => word,
            _ => "",
        }
    }

    fn number<T: std::str::FromStr + Default>(&self, field: &str) -> T {
        self.get(field).word().parse().unwrap_or_default()
    }
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    let mut left = text;
    std::iter::from_fn(move || {
        left = left.trim_ascii_start();
        let mut escaped = false;
        let end = left.bytes().position(|byte| {
            let ends = !escaped && (byte.is_ascii_whitespace() || b"(){}".contains(&byte));
            escaped = !escaped && byte == b'\\';
            ends
        });
        // A bracket is a word of its own.
        let (word, rest) = left.split_at(end.unwrap_or(left.len()).max(1).min(left.len()));
        left = rest;
        Some(word).filter(|word| !word.is_empty())
    })
}
