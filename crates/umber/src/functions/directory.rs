//! A `supabase/functions` directory, and what `config.toml` beside it says of the functions in it.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use super::sealed::{SEALED, opened};
use crate::config::ConfigError;

/// Edge Functions as they are, each run by Deno in a process of its own while somebody uses it.
///
/// Holds secrets, so it has no `Debug`.
#[derive(Clone)]
pub struct EdgeFunctions {
    pub(crate) deno: PathBuf,
    pub(crate) directory: PathBuf,
    pub(crate) npm_cache: PathBuf,
    /// What functions find in their environment beside what this server puts there.
    pub(crate) secrets: BTreeMap<String, String>,
    pub(crate) functions: BTreeMap<String, EdgeFunction>,
    /// Whether each request gets a process of its own.
    pub(crate) oneshot: bool,
    /// How long one may take until it listens, which includes fetching what it imports.
    pub start_timeout: Duration,
    /// How long one may take until it answers.
    pub request_timeout: Duration,
    /// How long one nobody calls keeps its process.
    pub idle_timeout: Duration,
    /// How many may run at once, those that are finishing included.
    pub max_processes: usize,
}

/// Holds secrets, so it has no `Debug`.
#[derive(Clone)]
pub(crate) struct EdgeFunction {
    /// Its own secrets, over the shared ones.
    pub secrets: BTreeMap<String, String>,
    pub entrypoint: PathBuf,
    pub imports: Imports,
    pub verify_jwt: bool,
}

/// How a function's bare imports resolve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Imports {
    None,
    /// A `deno.json`.
    Config(PathBuf),
    Map(PathBuf),
    /// A `package.json`, which Deno finds by itself.
    Package(PathBuf),
}

#[derive(Default, Deserialize)]
struct Project {
    #[serde(default)]
    functions: BTreeMap<String, Settings>,
    #[serde(default)]
    edge_runtime: EdgeRuntime,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeRuntime {
    enabled: Option<bool>,
    policy: Option<Policy>,
    deno_version: Option<toml::Value>,
    /// Where the CLI lets a debugger in. Nothing asks for one here.
    #[serde(rename = "inspector_port")]
    _inspector_port: Option<u16>,
    #[serde(default)]
    secrets: BTreeMap<String, toml::Value>,
}

#[derive(PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Policy {
    PerWorker,
    Oneshot,
}

/// Where Deno says it keeps things.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct About {
    npm_cache: PathBuf,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    enabled: Option<bool>,
    verify_jwt: Option<bool>,
    #[serde(default)]
    import_map: PathBuf,
    #[serde(default)]
    entrypoint: PathBuf,
    /// Readable already, being in the functions' directory; elsewhere they are not.
    #[serde(default)]
    static_files: Vec<PathBuf>,
}

const DIRECTORY: &str = "UMBER_FUNCTIONS_DIR";
const SECRETS: &str = "UMBER_FUNCTIONS_ENV_FILE";

impl EdgeFunctions {
    /// Reads `directory`, the `config.toml` beside it if there is one, and secrets from `env_file` or the directory's
    /// own `.env`. `variable` is what `env(NAME)` in the configuration looks up.
    ///
    /// Without `env_file`, a function's own `.env` goes before the shared one.
    pub fn read(
        deno: &Path,
        directory: &Path,
        env_file: Option<&Path>,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let wrong =
            |problem: &dyn std::fmt::Display| ConfigError::Invalid(DIRECTORY, problem.to_string());
        let misread = |problem: &dyn std::fmt::Display| wrong(&format!("config.toml: {problem}"));
        // Before the first request asks for it.
        let about = std::process::Command::new(deno).args(["info", "--json"]).output();
        let about = about.ok().and_then(|output| serde_json::from_slice(&output.stdout).ok());
        let Some(About { npm_cache }) = about else {
            return Err(ConfigError::Invalid("UMBER_DENO", "it does not run".into()));
        };
        let directory = directory.canonicalize().map_err(|e| wrong(&e))?;
        let project = directory.parent().unwrap_or(&directory);
        let config = project.join("config.toml");
        let mut settings: Project = match std::fs::read_to_string(&config) {
            Ok(text) => toml::from_str(&text).map_err(|e| {
                // Its own words quote the line, which may hold a secret.
                let before = e.span().map_or("", |span| &text[..span.start]);
                let line = before.matches('\n').count() + 1;
                misread(&format!("line {line}: {}", e.message()))
            })?,
            Err(e) if e.kind() == ErrorKind::NotFound => Project::default(),
            Err(e) => return Err(misread(&e)),
        };
        let runtime = settings.edge_runtime;
        if runtime.deno_version.is_some_and(|version| version.as_integer() != Some(2)) {
            return Err(misread(&"edge_runtime.deno_version: Umber supports 2 alone"));
        }
        for entry in std::fs::read_dir(&directory).map_err(|e| wrong(&e))?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_slug(&name) && entry.path().join("index.ts").exists() {
                settings.functions.entry(name).or_default();
            }
        }

        let mut functions = BTreeMap::new();
        for (name, settings) in settings.functions {
            if runtime.enabled == Some(false) || settings.enabled == Some(false) {
                continue;
            }
            let mut function = settings
                .function(&name, project, &directory)
                .map_err(|problem| misread(&format!("functions.{name}: {problem}")))?;
            let own = directory.join(&name).join(".env");
            if env_file.is_none() && own.exists() {
                function.secrets = read_secrets(&own)?;
            }
            functions.insert(name, function);
        }

        let mut secrets = BTreeMap::new();
        for (name, value) in runtime.secrets {
            let unnamed = || misread(&format!("edge_runtime.secrets.{name} is not text"));
            let value = value.as_str().ok_or_else(unnamed)?;
            let value = match value.strip_prefix("env(").and_then(|rest| rest.strip_suffix(')')) {
                Some(from) => {
                    variable(from).ok_or_else(|| misread(&format!("{from} is not set")))?
                }
                None => value.to_owned(),
            };
            let value = match value.strip_prefix(SEALED) {
                Some(sealed) => variable("DOTENV_PRIVATE_KEY")
                    .and_then(|keys| opened(sealed, &keys))
                    .ok_or_else(|| {
                        let problem = "DOTENV_PRIVATE_KEY does not open it";
                        misread(&format!("edge_runtime.secrets.{name}: {problem}"))
                    })?,
                None => value,
            };
            secrets.insert(name.to_uppercase(), value);
        }
        leave_out_ours(&mut secrets);
        let shared = directory.join(".env");
        if let Some(path) = env_file.or(shared.exists().then_some(&*shared)) {
            secrets.extend(read_secrets(path)?);
        }
        Ok(Self {
            deno: deno.into(),
            directory,
            npm_cache,
            secrets,
            functions,
            oneshot: runtime.policy == Some(Policy::Oneshot),
            start_timeout: Duration::from_secs(60),
            request_timeout: Duration::from_secs(150),
            idle_timeout: Duration::from_secs(60),
            max_processes: 20,
        })
    }
}

impl Settings {
    fn function(
        self,
        name: &str,
        project: &Path,
        directory: &Path,
    ) -> Result<EdgeFunction, String> {
        let own = directory.join(name);
        let given = |path: PathBuf| (path != Path::new("")).then(|| project.join(path));
        let entrypoint = given(self.entrypoint).unwrap_or_else(|| own.join("index.ts"));
        let entrypoint = entrypoint
            .canonicalize()
            .map_err(|e| format!("entrypoint {}: {e}", entrypoint.display()))?;
        for files in self.static_files {
            if !lexically(&project.join(&files)).starts_with(directory) {
                let files = files.display();
                return Err(format!("static_files outside the functions' directory: {files}"));
            }
        }
        let beside = entrypoint.parent().unwrap_or(directory);
        // As the CLI has them. The one for all is from before functions had their own.
        let found = [
            beside.join("deno.json"),
            beside.join("deno.jsonc"),
            own.join("deno.json"),
            own.join("deno.jsonc"),
            directory.join("import_map.json"),
            beside.join("package.json"),
        ];
        let is_plain = !found[..4].iter().any(|path| path.exists());
        if self.import_map == Path::new("") && is_plain && own.join("import_map.json").exists() {
            return Err("import_map.json of its own has to be named by import_map".into());
        }
        let imports = match given(self.import_map) {
            Some(path) if !path.exists() => {
                return Err(format!("import_map {}: not found", path.display()));
            }
            Some(path) => Some(path),
            None => found.into_iter().find(|path| path.exists()),
        };
        let is_away = |path: &Path| {
            let place = path.canonicalize().ok();
            !place.is_some_and(|path| path.parent().is_some_and(|at| entrypoint.starts_with(at)))
        };
        let imports = match imports {
            None => Imports::None,
            Some(path) => match path.file_stem().and_then(|stem| stem.to_str()) {
                Some("deno") => Imports::Config(path),
                // Deno finds it by itself, or not.
                Some("package") if is_away(&path) => {
                    return Err(format!("{} is not above the function's code", path.display()));
                }
                Some("package") => Imports::Package(path),
                _ => Imports::Map(path),
            },
        };
        Ok(EdgeFunction {
            secrets: BTreeMap::new(),
            entrypoint,
            imports,
            verify_jwt: self.verify_jwt.unwrap_or(true),
        })
    }
}

/// Without `..`, of a whole path that may be a pattern and so need not exist.
fn lexically(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut plain = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                plain.pop();
            }
            part => plain.push(part),
        }
    }
    plain
}

/// The names the CLI takes for functions.
fn is_slug(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c))
}

fn leave_out_ours(secrets: &mut BTreeMap<String, String>) {
    secrets.retain(|name, _| {
        let ours = name.starts_with("SUPABASE_");
        if ours {
            tracing::warn!(name, "left out: names in SUPABASE_ are the server's to set");
        }
        !ours
    });
}

pub fn read_secrets(path: &Path) -> Result<BTreeMap<String, String>, ConfigError> {
    let wrong = |problem: String| ConfigError::Invalid(SECRETS, problem);
    let text = std::fs::read_to_string(path).map_err(|e| wrong(e.to_string()))?;
    // Not the line itself, which may hold a secret.
    let secrets = parse_secrets(&text);
    let mut secrets = secrets.map_err(|line| wrong(format!("line {line} is not NAME=value")))?;
    leave_out_ours(&mut secrets);
    Ok(secrets)
}

/// `NAME=value` lines, as the CLI reads them: comments, `export`, `$NAME` for one before, and quotes, inside which a
/// value may go on for lines. The number of a line that is something else comes back.
fn parse_secrets(text: &str) -> Result<BTreeMap<String, String>, usize> {
    let mut secrets = BTreeMap::new();
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| !c.is_whitespace()) {
        rest = &rest[start..];
        if rest.starts_with('#') {
            rest = rest.split_once('\n').map_or("", |(_, rest)| rest);
            continue;
        }
        let wrong = text[..text.len() - rest.len()].matches('\n').count() + 1;
        let (name, after) = rest.split_once(['=', ':']).ok_or(wrong)?;
        let name = name.strip_prefix("export ").unwrap_or(name).trim();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "_.".contains(c)) {
            return Err(wrong);
        }
        let after = after.trim_start_matches([' ', '\t']);
        let quote = after.chars().next().filter(|c| "'\"".contains(*c));
        let value = match quote {
            Some(quote) => {
                let after = &after[1..];
                let mut ends = after.match_indices(quote).map(|(at, _)| at);
                let end = ends.find(|end| !after[..*end].ends_with('\\')).ok_or(wrong)?;
                rest = after[end..].split_once('\n').map_or("", |(_, rest)| rest);
                match quote {
                    '"' => expanded(&unescaped(&after[..end]), &secrets),
                    _ => after[..end].to_owned(),
                }
            }
            None => {
                let (line, after) = after.split_once('\n').unwrap_or((after, ""));
                rest = after;
                let comment = line.rfind(" #").max(line.rfind("\t#"));
                expanded(line[..comment.unwrap_or(line.len())].trim(), &secrets)
            }
        };
        secrets.insert(name.to_owned(), value);
    }
    Ok(secrets)
}

/// Leaves `\$`, which [`expanded`] reads.
fn unescaped(text: &str) -> String {
    let text = text.replace("\\n", "\n").replace("\\r", "\r");
    let mut plain = String::new();
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match characters.next_if(|next| character == '\\' && *next != '$') {
            Some(escaped) => plain.push(escaped),
            None => plain.push(character),
        }
    }
    plain
}

/// With what `known` has for `$NAME` and `${NAME}`, or nothing. `\$` is a dollar, and `$(` a parenthesis.
fn expanded(text: &str, known: &BTreeMap<String, String>) -> String {
    let mut whole = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (before, from) = rest.split_at(at);
        let inner = from[1..].trim_start_matches('(');
        let is_command = inner.len() < from.len() - 1;
        let inner = inner.strip_prefix('{').unwrap_or(inner);
        let is_name = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
        let (name, after) = inner.split_at(inner.find(|c| !is_name(c)).unwrap_or(inner.len()));
        rest = after.strip_prefix('}').unwrap_or(after);
        let reference = &from[..from.len() - rest.len()];
        match before.strip_suffix('\\') {
            Some(before) => whole.extend([before, reference]),
            None if is_command => whole.extend([before, &reference[1..]]),
            None if name.is_empty() => whole.extend([before, reference]),
            None => whole.extend([before, known.get(name).map_or("", String::as_str)]),
        }
    }
    whole + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_secrets_as_people_write_them() {
        let text = "# keys\n\nA=plain words # said\nexport B = 'as $is \\n'  # more\nC=\"two\\nlines\nand \\\"three\\\"\\r\"\nD=\nE=a#b";
        let secrets = parse_secrets(text).unwrap();
        let secrets: Vec<_> = secrets.iter().map(|(name, value)| (&**name, &**value)).collect();
        assert_eq!(
            secrets,
            [
                ("A", "plain words"),
                ("B", "as $is \\n"),
                ("C", "two\nlines\nand \"three\"\r"),
                ("D", ""),
                ("E", "a#b"),
            ]
        );
        for (value, wanted) in [
            ("a # b\t# c", "a # b"),
            ("$A-${A}.$B$ $", "x-x.$ $"),
            (r"\$A $(A) $a", "$A (A) $a"),
            (r#""$A \$A \t""#, "x $A t"),
            (r"'$A it\'s'", r"$A it\'s"),
        ] {
            let secrets = parse_secrets(&format!("A: x\nV={value}")).unwrap();
            assert_eq!(secrets["V"], wanted, "{value}");
        }
        for (bad, line) in [
            ("nonsense", 1),
            ("A=1\n\n=2", 3),
            ("A=1\nB='open", 2),
            ("A=\"open\\\"", 1),
            ("A B=1", 1),
        ] {
            assert_eq!(parse_secrets(bad), Err(line), "{bad}");
        }
    }
}
