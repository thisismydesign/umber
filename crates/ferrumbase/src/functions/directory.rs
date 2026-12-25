//! A `supabase/functions` directory, and what `config.toml` beside it says of the functions in it.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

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
    /// How long one may take until it listens, which includes fetching what it imports.
    pub start_timeout: Duration,
    /// How long one may take until it answers.
    pub request_timeout: Duration,
    /// How long one nobody calls keeps its process.
    pub idle_timeout: Duration,
    /// How many may run at once, those that are finishing included.
    pub max_processes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EdgeFunction {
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
}

#[derive(Default, Deserialize)]
struct Project {
    #[serde(default)]
    functions: BTreeMap<String, Settings>,
    #[serde(default)]
    edge_runtime: EdgeRuntime,
}

#[derive(Default, Deserialize)]
struct EdgeRuntime {
    #[serde(default)]
    secrets: BTreeMap<String, toml::Value>,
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

const DIRECTORY: &str = "FERRUMBASE_FUNCTIONS_DIR";
const SECRETS: &str = "FERRUMBASE_FUNCTIONS_ENV_FILE";

impl EdgeFunctions {
    /// Reads `directory`, the `config.toml` beside it if there is one, and secrets from `env_file` or the directory's
    /// own `.env`. `variable` is what `env(NAME)` in the configuration looks up.
    pub fn read(
        deno: &Path,
        directory: &Path,
        env_file: Option<&Path>,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let wrong = |path: &Path, problem: &dyn std::fmt::Display| {
            ConfigError::Invalid(DIRECTORY, format!("{}: {problem}", path.display()))
        };
        // Before the first request asks for it.
        let about = std::process::Command::new(deno).args(["info", "--json"]).output();
        let about = about.ok().and_then(|output| serde_json::from_slice(&output.stdout).ok());
        let Some(About { npm_cache }) = about else {
            let problem = format!("{} does not run", deno.display());
            return Err(ConfigError::Invalid("FERRUMBASE_DENO", problem));
        };
        let directory = directory.canonicalize().map_err(|e| wrong(directory, &e))?;
        let project = directory.parent().unwrap_or(&directory);
        let config = project.join("config.toml");
        let mut settings: Project = match std::fs::read_to_string(&config) {
            Ok(text) => toml::from_str(&text).map_err(|e| {
                // Its own words quote the line, which may hold a secret.
                let before = e.span().map_or("", |span| &text[..span.start]);
                let line = before.matches('\n').count() + 1;
                wrong(&config, &format!("line {line}: {}", e.message()))
            })?,
            Err(e) if e.kind() == ErrorKind::NotFound => Project::default(),
            Err(e) => return Err(wrong(&config, &e)),
        };
        for entry in std::fs::read_dir(&directory).map_err(|e| wrong(&directory, &e))?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_slug(&name) && entry.path().join("index.ts").exists() {
                settings.functions.entry(name).or_default();
            }
        }

        let mut functions = BTreeMap::new();
        for (name, settings) in settings.functions {
            if settings.enabled == Some(false) {
                continue;
            }
            let function = settings
                .function(&name, project, &directory)
                .map_err(|problem| wrong(&config, &format!("functions.{name}: {problem}")))?;
            functions.insert(name, function);
        }

        let mut secrets = BTreeMap::new();
        for (name, value) in settings.edge_runtime.secrets {
            let unnamed = || wrong(&config, &format!("edge_runtime.secrets.{name} is not text"));
            let value = value.as_str().ok_or_else(unnamed)?;
            let value = match value.strip_prefix("env(").and_then(|rest| rest.strip_suffix(')')) {
                Some(from) => {
                    variable(from).ok_or_else(|| wrong(&config, &format!("{from} is not set")))?
                }
                None => value.to_owned(),
            };
            secrets.insert(name, value);
        }
        secrets.extend(read_secrets(env_file, &directory.join(".env"))?);
        secrets.retain(|name, _| {
            let own = name.starts_with("SUPABASE_");
            if own {
                tracing::warn!(name, "left out: names in SUPABASE_ are the server's to set");
            }
            !own
        });
        Ok(Self {
            deno: deno.into(),
            directory,
            npm_cache,
            secrets,
            functions,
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
        // The last is what the CLI used before functions had their own.
        let found =
            [own.join("deno.json"), own.join("deno.jsonc"), directory.join("import_map.json")];
        let imports = match given(self.import_map) {
            Some(path) if !path.exists() => {
                return Err(format!("import_map {}: not found", path.display()));
            }
            Some(path) => Some(path),
            None => found.into_iter().find(|path| path.exists()),
        };
        let imports = match imports {
            None => Imports::None,
            Some(path) if path.file_stem().is_some_and(|stem| stem == "deno") => {
                Imports::Config(path)
            }
            Some(path) => Imports::Map(path),
        };
        Ok(EdgeFunction { entrypoint, imports, verify_jwt: self.verify_jwt.unwrap_or(true) })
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

fn read_secrets(
    given: Option<&Path>,
    default: &Path,
) -> Result<BTreeMap<String, String>, ConfigError> {
    let path = match given {
        Some(path) => path,
        None if default.exists() => default,
        None => return Ok(BTreeMap::new()),
    };
    let wrong =
        |problem: String| ConfigError::Invalid(SECRETS, format!("{}: {problem}", path.display()));
    let text = std::fs::read_to_string(path).map_err(|e| wrong(e.to_string()))?;
    // Not the line itself, which may hold a secret.
    parse_secrets(&text).map_err(|line| wrong(format!("line {line} is not NAME=value")))
}

/// `NAME=value` lines, as the CLI reads them: comments, `export`, and quotes, inside which a value may go on for
/// lines. The number of a line that is something else comes back.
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
        let (name, after) = rest.split_once('=').ok_or(wrong)?;
        let name = name.strip_prefix("export ").unwrap_or(name).trim();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "_.".contains(c)) {
            return Err(wrong);
        }
        let after = after.trim_start_matches([' ', '\t']);
        let quote = after.chars().next().filter(|c| "'\"".contains(*c));
        let value = match quote {
            Some(quote) => {
                let (value, after) = quoted(&after[1..], quote).ok_or(wrong)?;
                rest = after.split_once('\n').map_or("", |(_, rest)| rest);
                value
            }
            None => {
                let (line, after) = after.split_once('\n').unwrap_or((after, ""));
                rest = after;
                line.split_once(" #").map_or(line, |(value, _)| value).trim().to_owned()
            }
        };
        secrets.insert(name.to_owned(), value);
    }
    Ok(secrets)
}

/// What is inside the quotes, and what comes after them. Only double ones know escapes.
fn quoted(text: &str, quote: char) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut characters = text.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            c if c == quote => return Some((value, &text[at + 1..])),
            '\\' if quote == '"' => match characters.next()?.1 {
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                other => value.push(other),
            },
            other => value.push(other),
        }
    }
    None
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
        for (bad, line) in [("nonsense", 1), ("A=1\n\n=2", 3), ("A=1\nB='open", 2), ("A B=1", 1)] {
            assert_eq!(parse_secrets(bad), Err(line), "{bad}");
        }
    }
}
