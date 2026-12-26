//! Patterns as PostgreSQL's `like` and `~` read them, matched here: anybody may bring one, and PostgreSQL's own engine can
//! be made to think for seconds, on a connection that serves everybody.
//!
//! A text is gone through once, with every way the pattern could go on held at the same time, so the work is bounded by
//! the length of the one times that of the other. It is counted, too.

/// Of a pattern once it is taken apart, and of what its classes hold: some 60 KiB.
const MOST_STEPS: usize = 2000;
const DEEPEST: usize = 50;
/// As in PostgreSQL.
const MOST_TIMES: usize = 255;

/// What matching may still take, in steps, and how many characters it has come by.
pub struct Work {
    pub left: u64,
    pub characters: u64,
}

impl Work {
    pub fn of(left: u64) -> Self {
        Self { left, characters: 0 }
    }

    fn take(&mut self, steps: u64) {
        self.left = self.left.saturating_sub(steps);
    }

    /// One step; none when there is nothing left.
    fn step(&mut self) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        Some(())
    }
}

pub enum Pattern {
    Like { tokens: Vec<Token>, any_case: bool },
    Regex { steps: Vec<Step>, classes: Vec<Class> },
}

#[derive(Debug, PartialEq)]
pub enum Token {
    Anything,
    One,
    Is(char),
}

/// One thing to do; the next follows it.
#[derive(Clone, Debug)]
pub enum Step {
    /// Of the class with that number, since a part that is repeated has the same.
    One(usize),
    At(Place),
    /// Goes on at both.
    Either(usize, usize),
    End,
}

/// Characters.
pub struct Class {
    negated: bool,
    of: Vec<Kind>,
    /// Whether one that is there in the other case will do.
    any_case: bool,
}

enum Kind {
    Range(char, char),
    Is(fn(char) -> bool),
    IsNot(fn(char) -> bool),
}

#[derive(Clone, Copy, Debug)]
pub enum Place {
    Start,
    End,
    WordStart,
    WordEnd,
    WordEdge,
    NoWordEdge,
}

fn lower(one: char) -> char {
    one.to_lowercase().next().unwrap_or(one)
}

fn upper(one: char) -> char {
    one.to_uppercase().next().unwrap_or(one)
}

fn is_word(one: char) -> bool {
    one.is_alphanumeric() || one == '_'
}

impl Class {
    /// What it takes to look for one, as steps.
    fn work(&self) -> u64 {
        self.of.len() as u64 * if self.any_case { 3 } else { 1 }
    }

    fn has(&self, one: char) -> bool {
        let is = |one: char| {
            self.of.iter().any(|kind| match kind {
                Kind::Range(from, to) => (*from..=*to).contains(&one),
                Kind::Is(is) => is(one),
                Kind::IsNot(is) => !is(one),
            })
        };
        let any_case = || self.any_case && (is(lower(one)) || is(upper(one)));
        (is(one) || any_case()) != self.negated
    }
}

impl Place {
    fn is(self, before: Option<char>, after: Option<char>) -> bool {
        let (before_word, after_word) = (before.is_some_and(is_word), after.is_some_and(is_word));
        match self {
            Self::Start => before.is_none(),
            Self::End => after.is_none(),
            Self::WordStart => !before_word && after_word,
            Self::WordEnd => before_word && !after_word,
            Self::WordEdge => before_word != after_word,
            Self::NoWordEdge => before_word == after_word,
        }
    }
}

impl Pattern {
    /// In PostgreSQL's words when it is wrong. With `any_case` it is as `ilike` and `imatch` are.
    pub fn read(operator: &str, pattern: &str, any_case: bool) -> Result<Self, String> {
        let any_case = any_case || operator.starts_with('i');
        if operator.ends_with("like") {
            return Ok(Self::Like { tokens: like(pattern, any_case)?, any_case });
        }
        let regex = Reader::regex(pattern, any_case);
        regex.map_err(|reason| format!("invalid regular expression: {reason}"))
    }

    /// What it took to read it, as steps.
    pub fn work(&self) -> u64 {
        match self {
            Self::Like { tokens, .. } => tokens.len() as u64,
            Self::Regex { steps, classes } => {
                steps.len() as u64 + classes.iter().map(Class::work).sum::<u64>()
            }
        }
    }

    /// None when that takes more than what is left, which is nothing then.
    pub fn matches(&self, text: &str, work: &mut Work) -> Option<bool> {
        match self {
            Self::Like { tokens, any_case } => {
                let text = text.chars().map(|one| if *any_case { lower(one) } else { one });
                let text: Vec<_> = text.collect();
                work.take(text.len() as u64 / 4);
                is_like(tokens, &text, work)
            }
            Self::Regex { steps, classes } => matches(steps, classes, text, work),
        }
    }
}

/// `tokens` as `like` reads them.
fn like(pattern: &str, any_case: bool) -> Result<Vec<Token>, String> {
    let mut characters = pattern.chars().map(|one| if any_case { lower(one) } else { one });
    let mut tokens = vec![];
    while let Some(one) = characters.next() {
        tokens.push(match one {
            '%' => Token::Anything,
            '_' => Token::One,
            '\\' => {
                let wrong = "LIKE pattern must not end with escape character";
                Token::Is(characters.next().ok_or(wrong)?)
            }
            one => Token::Is(one),
        });
    }
    Ok(tokens)
}

/// Whether the whole text is like that.
pub fn is_like(tokens: &[Token], text: &[char], work: &mut Work) -> Option<bool> {
    // From the last `%` on, what follows it is tried at one place after another: never more than length by length.
    let (mut at, mut from, mut last, mut furthest) = (0, 0, None, 0);
    while from < text.len() {
        work.step()?;
        work.characters += u64::from(from == furthest);
        furthest = furthest.max(from + 1);
        match tokens.get(at) {
            Some(Token::Anything) => {
                at += 1;
                last = Some((at, from));
            }
            Some(token) if *token == Token::One || *token == Token::Is(text[from]) => {
                (at, from) = (at + 1, from + 1);
            }
            _ => {
                let Some((after, tried)) = last else { return Some(false) };
                (at, from) = (after, tried + 1);
                last = Some((after, tried + 1));
            }
        }
    }
    Some(tokens[at..].iter().all(|token| *token == Token::Anything))
}

/// The steps that wait for the next character.
struct Ways<'a> {
    steps: &'a [Step],
    waiting: Vec<usize>,
    /// By step, the last place it was reached at.
    reached: Vec<usize>,
}

impl Ways<'_> {
    /// Goes from a step as far as it gets without another character; true at the end of the pattern.
    fn go(
        &mut self,
        from: usize,
        at: usize,
        around: (Option<char>, Option<char>),
        work: &mut Work,
    ) -> Option<bool> {
        let mut left = vec![from];
        while let Some(step) = left.pop() {
            work.step()?;
            if std::mem::replace(&mut self.reached[step], at) == at {
                continue;
            }
            match &self.steps[step] {
                Step::One(_) => self.waiting.push(step),
                Step::At(place) if place.is(around.0, around.1) => left.push(step + 1),
                Step::At(_) => {}
                Step::Either(one, other) => left.extend([*one, *other]),
                Step::End => return Some(true),
            }
        }
        Some(false)
    }
}

/// Whether some part of the text matches.
fn matches(steps: &[Step], classes: &[Class], text: &str, work: &mut Work) -> Option<bool> {
    let mut ways = Ways { steps, waiting: vec![], reached: vec![0; steps.len()] };
    let mut before = None;
    let mut characters = text.chars().peekable();
    // Places count from one, since none has been reached before the first.
    for at in 1.. {
        let around = (before, characters.peek().copied());
        if ways.go(0, at, around, work)? {
            return Some(true);
        }
        let Some(one) = characters.next() else { break };
        work.characters += 1;
        let around = (Some(one), characters.peek().copied());
        for step in std::mem::take(&mut ways.waiting) {
            let Step::One(class) = &steps[step] else { continue };
            let class = &classes[*class];
            work.take(class.work());
            if class.has(one) && ways.go(step + 1, at + 1, around, work)? {
                return Some(true);
            }
        }
        before = Some(one);
    }
    Some(false)
}

/// What a pattern is made of.
enum Node {
    /// Of a class, by its number.
    One(usize),
    At(Place),
    /// One after the other.
    All(Vec<Node>),
    Either(Vec<Node>),
    /// At least, and at most.
    Times(Box<Node>, usize, Option<usize>),
}

struct Reader {
    characters: Vec<char>,
    at: usize,
    any_case: bool,
    depth: usize,
    classes: Vec<Class>,
}

const PARENTHESES: &str = "parentheses () not balanced";
const BRACKETS: &str = "brackets [] not balanced";
const ESCAPE: &str = r"invalid escape \ sequence";
const TIMES: &str = "invalid repetition count(s)";
const OPERAND: &str = "quantifier operand invalid";
const RANGE: &str = "invalid character range";
const COMPLEX: &str = "regular expression is too complex";

fn unsupported(what: &str) -> String {
    format!("{what} not supported by Ferrumbase")
}

/// The kinds of characters that have a name.
fn named(name: &str) -> Option<fn(char) -> bool> {
    Some(match name {
        "alnum" => char::is_alphanumeric,
        "alpha" => char::is_alphabetic,
        "ascii" => |one| one.is_ascii(),
        "blank" => |one| one == ' ' || one == '\t',
        "cntrl" => char::is_control,
        "digit" => |one| one.is_ascii_digit(),
        "graph" => |one| !one.is_control() && !one.is_whitespace(),
        "lower" => char::is_lowercase,
        "print" => |one| !one.is_control(),
        "punct" => |one| !(one.is_control() || one.is_whitespace() || one.is_alphanumeric()),
        "space" => char::is_whitespace,
        "upper" => char::is_uppercase,
        "xdigit" => |one| one.is_ascii_hexdigit(),
        "word" => is_word,
        _ => return None,
    })
}

/// What follows a backslash, and is neither a place nor a character.
fn escaped_kind(one: char) -> Option<Kind> {
    Some(match one {
        'd' => Kind::Is(|one| one.is_ascii_digit()),
        's' => Kind::Is(char::is_whitespace),
        'w' => Kind::Is(is_word),
        'D' => Kind::IsNot(|one| one.is_ascii_digit()),
        'S' => Kind::IsNot(char::is_whitespace),
        'W' => Kind::IsNot(is_word),
        _ => return None,
    })
}

impl Reader {
    fn regex(pattern: &str, any_case: bool) -> Result<Pattern, String> {
        if pattern.starts_with("***") {
            return Err(unsupported("directors (***) are"));
        }
        let mut reader = Self {
            characters: pattern.chars().collect(),
            at: 0,
            any_case,
            depth: 0,
            classes: vec![],
        };
        let options: Option<(&str, _)> =
            pattern.strip_prefix("(?").and_then(|rest| rest.split_once(')'));
        if let Some((options, _)) = options
            && options.starts_with(|one: char| one.is_ascii_alphabetic())
        {
            reader.at = "(?)".len() + options.len();
            reader.any_case = match options {
                "i" => true,
                "c" => false,
                _ => return Err(unsupported("options other than (?i) and (?c) are")),
            };
        }
        let node = reader.either()?;
        if reader.next().is_some() {
            return Err(PARENTHESES.into());
        }
        let parts = reader.classes.iter().map(|class| class.of.len()).sum();
        let mut writer = Writer { steps: vec![], parts };
        writer.write(&node)?;
        writer.steps.push(Step::End);
        Ok(Pattern::Regex { steps: writer.steps, classes: reader.classes })
    }

    /// What is some characters ahead.
    fn ahead(&self, by: usize) -> Option<char> {
        self.characters.get(self.at + by).copied()
    }

    fn next(&mut self) -> Option<char> {
        let one = self.ahead(0);
        self.at += usize::from(one.is_some());
        one
    }

    fn next_of(&mut self, wanted: impl Fn(char) -> bool) -> Option<char> {
        self.ahead(0).filter(|one| wanted(*one)).and_then(|_| self.next())
    }

    fn next_if(&mut self, one: char) -> bool {
        self.next_of(|next| next == one).is_some()
    }

    fn next_are(&mut self, wanted: &str) -> bool {
        let are = wanted.chars().enumerate().all(|(n, one)| self.ahead(n) == Some(one));
        self.at += if are { wanted.len() } else { 0 };
        are
    }

    /// As many as are wanted.
    fn text(&mut self, wanted: impl Fn(char) -> bool) -> String {
        std::iter::from_fn(|| self.next_of(&wanted)).collect()
    }

    /// Up to a closing parenthesis, or the end.
    fn either(&mut self) -> Result<Node, String> {
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err(COMPLEX.into());
        }
        let mut branches = vec![self.branch()?];
        while self.next_if('|') {
            branches.push(self.branch()?);
        }
        self.depth -= 1;
        Ok(Node::Either(branches))
    }

    fn branch(&mut self) -> Result<Node, String> {
        let mut parts = vec![];
        while let Some(one) = self.next_of(|one| !"|)".contains(one)) {
            let part = self.part(one)?;
            // Nothing is repeated twice, and no place is.
            let may_repeat = !matches!(part, Node::At(_));
            parts.push(if may_repeat { self.repeated(part)? } else { part });
        }
        Ok(Node::All(parts))
    }

    fn class(&mut self, negated: bool, of: Vec<Kind>) -> Node {
        self.classes.push(Class { negated, of, any_case: self.any_case });
        Node::One(self.classes.len() - 1)
    }

    fn part(&mut self, one: char) -> Result<Node, String> {
        let next = self.ahead(0);
        Ok(match one {
            '*' | '+' | '?' => return Err(OPERAND.into()),
            '{' if next.is_some_and(|next| next.is_ascii_digit()) => return Err(OPERAND.into()),
            '^' => Node::At(Place::Start),
            '$' => Node::At(Place::End),
            '.' => self.class(true, vec![]),
            '[' if self.next_are("[:<:]]") => Node::At(Place::WordStart),
            '[' if self.next_are("[:>:]]") => Node::At(Place::WordEnd),
            '[' => self.bracket()?,
            '(' => {
                if self.next_if('?') && !self.next_if(':') {
                    let known = self.next_of(|one| "=!<#".contains(one));
                    let look = unsupported("look-around and comments are");
                    return Err(if known.is_some() { look } else { OPERAND.into() });
                }
                let inner = self.either()?;
                self.next_if(')').then_some(inner).ok_or(PARENTHESES)?
            }
            '\\' => {
                let one = self.next().ok_or(ESCAPE)?;
                let place = match one {
                    'A' => Some(Place::Start),
                    'Z' => Some(Place::End),
                    'm' => Some(Place::WordStart),
                    'M' => Some(Place::WordEnd),
                    'y' => Some(Place::WordEdge),
                    'Y' => Some(Place::NoWordEdge),
                    _ => None,
                };
                match (place, escaped_kind(one)) {
                    (Some(place), _) => Node::At(place),
                    (None, Some(kind)) => self.class(false, vec![kind]),
                    (None, None) => {
                        let one = self.escaped(one)?;
                        self.class(false, vec![Kind::Range(one, one)])
                    }
                }
            }
            one => self.class(false, vec![Kind::Range(one, one)]),
        })
    }

    /// The character that follows a backslash, or that what follows it stands for.
    fn escaped(&mut self, one: char) -> Result<char, String> {
        Ok(match one {
            'a' => '\x07',
            'b' => '\x08',
            'B' => '\\',
            'e' => '\x1b',
            'f' => '\x0c',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\x0b',
            'u' | 'U' => {
                let count = if one == 'u' { 4 } else { 8 };
                let digits: String = std::iter::from_fn(|| self.next()).take(count).collect();
                let is_whole =
                    digits.len() == count && digits.chars().all(|one| one.is_ascii_hexdigit());
                let code = u32::from_str_radix(&digits, 16).ok().filter(|_| is_whole);
                code.and_then(char::from_u32).ok_or(ESCAPE)?
            }
            '1'..='9' => return Err(unsupported("back references are")),
            '0' | 'c' | 'x' => return Err(unsupported(r"\0, \c and \x are")),
            one if one.is_ascii_alphanumeric() => return Err(ESCAPE.into()),
            one => one,
        })
    }

    /// What is between brackets, after the first.
    fn bracket(&mut self) -> Result<Node, String> {
        let negated = self.next_if('^');
        let mut kinds = vec![];
        // At once, neither of these means anything.
        let mut first = self.next_of(|one| "]-".contains(one));
        loop {
            let from = first.take().or_else(|| self.next()).ok_or(BRACKETS)?;
            if from == ']' && !kinds.is_empty() {
                break;
            }
            let is_last = self.ahead(0).is_none_or(|one| one == ']');
            if from == '-' && !kinds.is_empty() && !is_last {
                return Err(RANGE.into());
            }
            let Some(from) = self.one_of(from, &mut kinds)? else { continue };
            let mut to = from;
            // A hyphen before the closing bracket is one.
            if self.ahead(1).is_some_and(|one| one != ']') && self.next_if('-') {
                let one = self.next().ok_or(BRACKETS)?;
                to = self.one_of(one, &mut vec![])?.ok_or(RANGE)?;
            }
            if to < from {
                return Err(RANGE.into());
            }
            kinds.push(Kind::Range(from, to));
        }
        Ok(self.class(negated, kinds))
    }

    /// A character between brackets; or a kind of them, which is added to `kinds`.
    fn one_of(&mut self, one: char, kinds: &mut Vec<Kind>) -> Result<Option<char>, String> {
        if one == '[' && self.next_if(':') {
            let name = self.text(|one| one.is_ascii_alphabetic());
            let is = named(&name).ok_or("invalid character class")?;
            if !(self.next_if(':') && self.next_if(']')) {
                return Err(BRACKETS.into());
            }
            kinds.push(Kind::Is(is));
            return Ok(None);
        }
        if one == '[' && self.next_of(|one| ".=".contains(one)).is_some() {
            return Err(unsupported("collating elements are"));
        }
        if one != '\\' {
            return Ok(Some(one));
        }
        let one = self.next().ok_or(ESCAPE)?;
        if let Some(kind) = escaped_kind(one) {
            kinds.push(kind);
            return Ok(None);
        }
        if "AZmMyY".contains(one) {
            return Err(ESCAPE.into());
        }
        self.escaped(one).map(Some)
    }

    /// With the quantifier that follows it, if there is one.
    fn repeated(&mut self, part: Node) -> Result<Node, String> {
        let counts = self.ahead(1).is_some_and(|one| one.is_ascii_digit());
        let is_quantifier = |one| "*+?".contains(one) || one == '{' && counts;
        let (least, most) = match self.next_of(is_quantifier) {
            None => return Ok(part),
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some(_) => {
                let inside = self.text(|one| one != '}');
                if !self.next_if('}') {
                    let is_count = inside.chars().all(|one| one.is_ascii_digit() || one == ',');
                    return Err(if is_count { "braces {} not balanced" } else { TIMES }.into());
                }
                let number = |text: &str| {
                    let is_number =
                        !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
                    text.parse().ok().filter(|times| is_number && *times <= MOST_TIMES)
                };
                let (least, most) = match inside.split_once(',') {
                    None => (number(&inside), Some(number(&inside))),
                    Some((least, "")) => (number(least), None),
                    Some((least, most)) => (number(least), Some(number(most))),
                };
                let most = most.map(|most| most.ok_or(TIMES)).transpose()?;
                (least.ok_or(TIMES)?, most)
            }
        };
        if most.is_some_and(|most| most < least) {
            return Err(TIMES.into());
        }
        // Whether it takes as much as it can or as little makes no difference to whether there is a match.
        self.next_if('?');
        Ok(Node::Times(Box::new(part), least, most))
    }
}

struct Writer {
    steps: Vec<Step>,
    /// Also those that take no steps, since even nothing can be repeated too often.
    parts: usize,
}

impl Writer {
    /// A place for a step that depends on what follows.
    fn later(&mut self) -> usize {
        self.steps.push(Step::End);
        self.steps.len() - 1
    }

    /// Adds the steps of a part to those before it.
    fn write(&mut self, node: &Node) -> Result<(), String> {
        self.parts += 1;
        if self.parts > MOST_STEPS {
            return Err(COMPLEX.into());
        }
        match node {
            Node::One(class) => self.steps.push(Step::One(*class)),
            Node::At(place) => self.steps.push(Step::At(*place)),
            Node::All(parts) => parts.iter().try_for_each(|part| self.write(part))?,
            Node::Either(branches) => {
                let mut ends = vec![];
                for (n, branch) in branches.iter().enumerate() {
                    let is_last = n + 1 == branches.len();
                    let start = (!is_last).then(|| self.later());
                    self.write(branch)?;
                    ends.push(self.later());
                    let after = self.steps.len();
                    start.into_iter().for_each(|at| self.steps[at] = Step::Either(at + 1, after));
                }
                let after = self.steps.len();
                ends.into_iter().for_each(|at| self.steps[at] = Step::Either(after, after));
            }
            Node::Times(part, least, most) => {
                (0..*least).try_for_each(|_| self.write(part))?;
                let mut starts = vec![];
                for _ in *least..most.unwrap_or(least + 1) {
                    starts.push(self.later());
                    self.write(part)?;
                }
                if most.is_none() {
                    self.steps.push(Step::Either(starts[0], starts[0]));
                }
                let after = self.steps.len();
                starts.into_iter().for_each(|at| self.steps[at] = Step::Either(at + 1, after));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is(operator: &str, pattern: &str, text: &str) -> Option<bool> {
        Pattern::read(operator, pattern, false).unwrap().matches(text, &mut Work::of(1_000_000))
    }

    #[test]
    fn matches_as_postgresql_does() {
        for (operator, pattern, text, expected) in [
            ("like", "a%", "abc", true),
            ("like", "a_c", "abc", true),
            ("like", "A%", "abc", false),
            ("ilike", "A%C", "abBc", true),
            ("like", r"10\%", "10%", true),
            ("like", r"10\%", "100", false),
            ("like", "%a%b", "xaxb", true),
            ("match", "", "", true),
            ("match", "b", "abc", true),
            ("match", "^b", "abc", false),
            ("imatch", "^A.C$", "abc", true),
            ("match", "(?i)^A", "abc", true),
            ("imatch", "(?c)^A", "abc", false),
            ("match", "^(a|bc)+$", "abca", true),
            ("match", "^(?:a*)*$", "aab", false),
            ("match", "^a{2,3}$", "aaaa", false),
            ("match", "^a{2,}?$", "aaaa", true),
            ("match", "^a{2}$", "aa", true),
            ("match", "a{,2}", "a{,2}", true),
            ("match", r"\mis\M", "this is it", true),
            ("match", r"\yhi\Y", "this hit", true),
            ("match", r"\Aab\Z", "ab", true),
            ("match", r"^[]a-c[:digit:]\w-]+$", "]b7_-", true),
            ("match", r"^[^\d\n]$", "\n", false),
            ("match", r"^\D\S\W\s$", "xy. ", true),
            ("match", r"\u00e9\t\.", "é\t.", true),
            ("match", "a.b", "a\nb", true),
            ("imatch", "[^é]", "É", false),
            ("match", "[[:<:]]is[[:>:]]", "this is it", true),
            ("match", "[[:<:]]his", "this is it", false),
            ("match", "^[[:punct:]]+$", "€–¿!", true),
        ] {
            assert_eq!(is(operator, pattern, text), Some(expected), "{operator} {pattern} {text}");
        }
        for (name, one) in [
            ("alnum", "a"),
            ("alpha", "é"),
            ("ascii", "~"),
            ("blank", "\t"),
            ("cntrl", "\u{1}"),
            ("graph", "!"),
            ("lower", "a"),
            ("print", " "),
            ("punct", "!"),
            ("space", "\n"),
            ("upper", "A"),
            ("xdigit", "f"),
            ("word", "_"),
        ] {
            assert_eq!(is("match", &format!("[[:{name}:]]"), one), Some(true), "{name}");
        }
        for escape in [r"\a", r"\b", r"\B", r"\e", r"\f", r"\r", r"\v"] {
            assert_eq!(is("match", escape, "x"), Some(false));
        }
    }

    #[test]
    fn says_what_is_wrong() {
        let nested = format!("{}{}", "(".repeat(60), ")".repeat(60));
        for (pattern, reason) in [
            ("(a", PARENTHESES),
            ("a)", PARENTHESES),
            ("[a", BRACKETS),
            ("[]", BRACKETS),
            ("[a-", BRACKETS),
            ("[[:alpha", BRACKETS),
            ("[[:odd:]]", "invalid character class"),
            ("[b-a]", RANGE),
            ("[a-b-c]", RANGE),
            (r"[a-\d]", RANGE),
            (r"[\y]", ESCAPE),
            (r"a\", ESCAPE),
            (r"\q", ESCAPE),
            (r"\u12", ESCAPE),
            (r"\ud800", ESCAPE),
            ("*a", OPERAND),
            ("a|{2}", OPERAND),
            ("a**", OPERAND),
            ("^*", OPERAND),
            ("(?z)a", "options other than (?i) and (?c) are not supported by Ferrumbase"),
            ("a(?i)", OPERAND),
            ("a{2", "braces {} not balanced"),
            ("a{2x", TIMES),
            ("a{2,1}", TIMES),
            ("a{256}", TIMES),
            ("a{1,x}", TIMES),
            ("a{1x}", TIMES),
            ("a(?=b)", "look-around and comments are not supported by Ferrumbase"),
            ("***=a", "directors (***) are not supported by Ferrumbase"),
            (r"(a)\1", "back references are not supported by Ferrumbase"),
            (r"\x41", r"\0, \c and \x are not supported by Ferrumbase"),
            ("[[.a.]]", "collating elements are not supported by Ferrumbase"),
            ("(a?b?c?d?X?){255}", COMPLEX),
            ("((((){255}){255}){255}){255}", COMPLEX),
            (&nested, COMPLEX),
        ] {
            let said = Pattern::read("match", pattern, false).err();
            assert_eq!(said, Some(format!("invalid regular expression: {reason}")), "{pattern}");
        }
        let said = Pattern::read("ilike", "a\\", false).err().unwrap();
        assert_eq!(said, "LIKE pattern must not end with escape character");
    }

    #[test]
    fn counts_what_classes_hold() {
        let of = |count: u32| {
            (0..count).map(|n| char::from_u32(0x4e00 + n).unwrap()).collect::<String>()
        };
        let read = |pattern: &str| Pattern::read("match", pattern, false);
        // However often it is repeated, it is there once.
        let Ok(Pattern::Regex { steps, classes }) = read("([a-z_]{100}){5}") else { panic!() };
        assert_eq!((steps.len(), classes.len()), (507, 1));
        assert!(read(&format!("([{}]{{255}}){{7}}", of(500))).is_err());
        assert!(read(&format!("[{}]", of(2100))).is_err());
        let pattern = read(&format!("[{}]", of(1800))).unwrap();
        assert!(pattern.work() > 1800);
        let mut work = Work::of(1_000_000);
        assert_eq!(pattern.matches(&"x".repeat(100), &mut work), Some(false));
        assert!(work.left < 1_000_000 - 180_000 && work.characters == 100);
        assert_eq!((pattern.matches(&"x".repeat(1000), &mut work), work.left), (None, 0));
        assert!((500..600).contains(&work.characters), "{}", work.characters);
    }

    #[test]
    fn does_only_so_much() {
        let text = "ab".repeat(10_000);
        for (operator, pattern) in [
            ("match", "(a?b?a?b?){50}c"),
            ("like", "%a%b_____________%c"),
            ("imatch", "(((a*)*)*)*c"),
        ] {
            let pattern = Pattern::read(operator, pattern, false).unwrap();
            assert_eq!(pattern.matches(&text, &mut Work::of(10_000)), None);
            let mut work = Work::of(u64::MAX);
            assert_eq!(pattern.matches(&text, &mut work), Some(false));
            assert_eq!(work.characters, 20_000);
            assert!(u64::MAX - work.left < 20_000_000, "{}", u64::MAX - work.left);
        }
    }
}
